---
sidebar_position: 14
title: TLS (unified)
description: "NoxTLS unified TLS API reference: one connection type for TLS 1.2 and TLS 1.3 with automatic version negotiation, nonblocking handshake, client authentication and exporters."
keywords:
  - noxtls
  - tls api
  - version negotiation
  - tls 1.2
  - tls 1.3
---

# TLS (unified)

One connection type for TLS 1.2 and TLS 1.3 over a stream transport, with automatic version negotiation. Use this API unless you need a feature that only a version-specific context exposes. It does not cover DTLS.

## Header and enablement

Header: `noxtls_tls_unified.h`. Available when at least one of `NOXTLS_FEATURE_TLS12` and `NOXTLS_FEATURE_TLS13` is enabled.

## Minimal example

A complete translation unit: a client that negotiates TLS 1.3 or TLS 1.2, sends a request and reads one response. Install trust anchors first. See [Certificate verification](../guides/certificate-verification.md).

```c
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls_unified.h"

extern int32_t send_cb(void *user, const uint8_t *data, uint32_t len);
extern int32_t recv_cb(void *user, uint8_t *data, uint32_t len);

noxtls_return_t tls_client_roundtrip(void *transport, const char *host,
                                     const uint8_t *req, uint32_t req_len,
                                     uint8_t *resp, uint32_t *resp_len)
{
    static noxtls_tls_connection_t conn;   /* several kilobytes: keep it off small stacks */
    noxtls_return_t rc;

    rc = noxtls_tls_connection_init(&conn, TLS_ROLE_CLIENT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_connection_set_io_callbacks(&conn, send_cb, recv_cb, transport);
    (void)noxtls_tls_connection_set_sni(&conn, (const uint8_t *)host, (uint16_t)strlen(host));

    rc = noxtls_tls_connection_connect(&conn);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* noxtls_tls_connection_get_version(&conn) is TLS_VERSION_1_3 or TLS_VERSION_1_2. */
        rc = noxtls_tls_connection_send(&conn, req, req_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_recv(&conn, resp, resp_len);   /* capacity in, bytes out */
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls_connection_close(&conn);
    }
    (void)noxtls_tls_connection_free(&conn);
    return rc;
}
```

A server sets its certificate and key in place of the SNI call and calls `noxtls_tls_connection_accept()`.

## Lifetime and ownership

- `noxtls_tls_connection_t` is caller-allocated. It embeds the larger of the two version contexts.
- Every pointer you pass to a setter is borrowed, not copied: the SNI name, certificates, chains, keys, allow-lists, ALPN lists, CRL and verify policy. Keep them valid until `noxtls_tls_connection_free()`. The one exception is `noxtls_tls_connection_set_tls13_session()`, which copies the session.
- Settings are stored in the connection and applied to the TLS 1.2 or TLS 1.3 context when the version is chosen.
- Configure before the handshake starts. Several setters return `NOXTLS_RETURN_FAILED` afterwards.
- When a handshake fails, the version context is freed and wiped.

## Types

### noxtls_tls_connection_t

Unified TLS connection: one context for either TLS 1.2 or TLS 1.3. The server uses [noxtls_tls_connection_accept](#noxtls_tls_connection_accept), which detects the version from the ClientHello. The client uses [noxtls_tls_connection_connect](#noxtls_tls_connection_connect).

Fields that applications may read:

| Field | Meaning |
|-------|---------|
| `base` | [tls_context_t](./tls.md#tls_context_t) for I/O and for the first record a server receives. |
| `negotiated_version` | 0 before the handshake, `TLS_VERSION_1_2` or `TLS_VERSION_1_3` after. |
| `is_tls13` | 1 if the active context is TLS 1.3. |
| `fixed_version` | 1 if only one version is allowed. |
| `min_version`, `max_version` | Allowed version range. The default minimum is TLS 1.2. |
| `ver` | Union of [tls12_context_t](./tls12.md#tls12_context_t) (`ver.tls12`) and [tls13_context_t](./tls13.md#tls13_context_t) (`ver.tls13`). Exactly one is active after the handshake started. |

Use `conn.ver.tls13` or `conn.ver.tls12` to call a version-specific function that has no unified wrapper, for example `noxtls_tls13_session_export()`. Check `is_tls13` first.

## Initialization and cleanup

### `noxtls_tls_connection_init`

```c
noxtls_return_t noxtls_tls_connection_init(noxtls_tls_connection_t *conn, tls_role_t role);
```

Initialize for automatic version negotiation between TLS 1.2 and TLS 1.3.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_NOT_SUPPORTED` when the role is compiled out.

### `noxtls_tls_connection_init_version`

```c
noxtls_return_t noxtls_tls_connection_init_version(noxtls_tls_connection_t *conn, tls_role_t role, uint16_t version);
```

Initialize for one fixed version: `TLS_VERSION_1_2` or `TLS_VERSION_1_3`. The corresponding feature must be enabled.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_NOT_SUPPORTED`.

### `noxtls_tls_connection_set_version_range`

```c
noxtls_return_t noxtls_tls_connection_set_version_range(noxtls_tls_connection_t *conn,
                                                        uint16_t min_version,
                                                        uint16_t max_version);
```

Restrict or widen the allowed version range before the handshake starts. Values are `TLS_VERSION_1_0` to `TLS_VERSION_1_3`. TLS 1.0 and 1.1 need their build features.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` once the handshake started; `NOXTLS_RETURN_INVALID_PARAM` for values out of range or `min_version` above `max_version`; `NOXTLS_RETURN_NOT_SUPPORTED` when a version is not built, or when a setting already made (CNSA 2.0 mode, TLS 1.3 policy) requires TLS 1.3.

### `noxtls_tls_connection_free`

```c
noxtls_return_t noxtls_tls_connection_free(noxtls_tls_connection_t *conn);
```

Free the active version context and clear the connection structure.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`.

## I/O

### `noxtls_tls_connection_set_io_callbacks`

```c
noxtls_return_t noxtls_tls_connection_set_io_callbacks(noxtls_tls_connection_t *conn,
                                                       tls_send_callback_t send_cb,
                                                       tls_recv_callback_t recv_cb,
                                                       void *user_data);
```

Set the send and receive callbacks and their `user_data`. Required before accept or connect. The callback contract is in [Nonblocking I/O](../guides/nonblocking-io.md#the-callback-contract).

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`.

### `noxtls_tls_connection_set_io_mode`

```c
noxtls_return_t noxtls_tls_connection_set_io_mode(noxtls_tls_connection_t *conn,
                                                  tls_io_mode_t mode);
```

Select `TLS_IO_MODE_BLOCKING` (default) or `TLS_IO_MODE_NON_BLOCKING`. In nonblocking mode the handshake and record functions can return `NOXTLS_RETURN_WANT_READ` or `NOXTLS_RETURN_WANT_WRITE`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` once the handshake started; `NOXTLS_RETURN_INVALID_PARAM` for an unknown mode.

### `noxtls_tls_connection_set_io_tx_queue_limit`

```c
noxtls_return_t noxtls_tls_connection_set_io_tx_queue_limit(
    noxtls_tls_connection_t *conn, uint32_t limit);
```

Set the limit of the encrypted-output queue used in nonblocking mode. The default is `NOXTLS_TLS_IO_TX_QUEUE_LIMIT` (262144 bytes). The limit must hold at least one protected record.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` once the handshake started; `NOXTLS_RETURN_INVALID_PARAM` for a limit that is too small.

### `noxtls_tls_connection_flush`

```c
noxtls_return_t noxtls_tls_connection_flush(noxtls_tls_connection_t *conn);
```

Write queued encrypted output without advancing the handshake. Call it when the transport reports writability.

**Returns:** `NOXTLS_RETURN_SUCCESS` when the queue is empty; `NOXTLS_RETURN_WANT_WRITE` when output remains; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` on a transport error.

### `noxtls_tls_connection_set_time_callback`

```c
noxtls_return_t noxtls_tls_connection_set_time_callback(noxtls_tls_connection_t *conn, tls_time_callback_t time_cb);
```

Set an optional monotonic millisecond time callback.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`.

## Server configuration

### `noxtls_tls_connection_set_server_cert`

```c
noxtls_return_t noxtls_tls_connection_set_server_cert(noxtls_tls_connection_t *conn, uint8_t *cert, uint32_t cert_len);
```

Server: the DER leaf certificate. Borrowed. Applied to the chosen context at accept. The parameter is a non-const pointer.

### `noxtls_tls_connection_set_server_cert_chain`

```c
noxtls_return_t noxtls_tls_connection_set_server_cert_chain(noxtls_tls_connection_t *conn,
                                                            const uint8_t **certs,
                                                            const uint32_t *cert_lens,
                                                            uint32_t cert_count);
```

Server: intermediate certificates (DER) to send after the leaf. Borrowed.

### `noxtls_tls_connection_set_server_private_key`

```c
noxtls_return_t noxtls_tls_connection_set_server_private_key(noxtls_tls_connection_t *conn, void *rsa_key);
```

Server: RSA private key (`rsa_key_t *`, borrowed) for the ServerKeyExchange signature in TLS 1.2 and CertificateVerify in TLS 1.3.

### `noxtls_tls_connection_set_server_private_key_ecdsa`

```c
noxtls_return_t noxtls_tls_connection_set_server_private_key_ecdsa(noxtls_tls_connection_t *conn, void *ecc_key);
```

Server: ECDSA private key (`ecc_key_t *`, borrowed) that matches the certificate given with `noxtls_tls_connection_set_server_cert()`. Enables ECDHE-ECDSA suites.

### `noxtls_tls_connection_set_server_private_mldsa87`

```c
noxtls_return_t noxtls_tls_connection_set_server_private_mldsa87(noxtls_tls_connection_t *conn,
    const uint8_t *key, uint32_t key_len);
```

Server: expanded ML-DSA-87 secret key for TLS 1.3. Borrowed. Requires `NOXTLS_FEATURE_ML_DSA`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_KEY_SIZE` for a wrong `key_len`; `NOXTLS_RETURN_FAILED` once the handshake started; `NOXTLS_RETURN_NOT_SUPPORTED`.

### `noxtls_tls_connection_set_server_cipher_suites`

```c
noxtls_return_t noxtls_tls_connection_set_server_cipher_suites(noxtls_tls_connection_t *conn,
                                                               const uint16_t *suites,
                                                               uint32_t count);
```

Server: cipher-suite allowlist (wire identifiers) for both versions. Borrowed.

### `noxtls_tls_connection_set_server_alpn_protocols`

```c
noxtls_return_t noxtls_tls_connection_set_server_alpn_protocols(noxtls_tls_connection_t *conn,
                                                                const uint8_t **protocols,
                                                                uint32_t count);
```

Server: supported ALPN protocol names (NUL-terminated strings) in preference order. Borrowed.

The six setters above without a listed return value return `NOXTLS_RETURN_SUCCESS` or `NOXTLS_RETURN_NULL`.

## Client configuration

### `noxtls_tls_connection_set_sni`

```c
noxtls_return_t noxtls_tls_connection_set_sni(noxtls_tls_connection_t *conn, const uint8_t *name, uint16_t name_len);
```

Client: the server host name. It is sent as SNI and checked against the server certificate. Borrowed, not copied. Since 0.3.0 the name is `const uint8_t *`. Cast string literals, for example `(const uint8_t *)"example.com"`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`.

### `noxtls_tls_connection_set_client_cipher_suites`

```c
noxtls_return_t noxtls_tls_connection_set_client_cipher_suites(noxtls_tls_connection_t *conn,
                                                               const uint16_t *suites, uint32_t count);
```

Client: restrict the TLS 1.2 cipher suites offered and accepted. Borrowed until the connection is freed. NULL or a zero count restores the defaults. TLS 1.3 has no client cipher-suite selection and ignores this list.

### `noxtls_tls_connection_set_client_groups`

```c
noxtls_return_t noxtls_tls_connection_set_client_groups(noxtls_tls_connection_t *conn,
                                                        const uint16_t *groups, uint32_t count);
```

Client: restrict `supported_groups`. The server's key exchange group must be in the list. Applies to TLS 1.2 and TLS 1.3.

### `noxtls_tls_connection_set_client_signature_algorithms`

```c
noxtls_return_t noxtls_tls_connection_set_client_signature_algorithms(noxtls_tls_connection_t *conn,
                                                                      const uint16_t *algs, uint32_t count);
```

Client: restrict `signature_algorithms`. The server's signature scheme must be in the list. Applies to TLS 1.2 and TLS 1.3.

### `noxtls_tls_connection_set_client_fallback_scsv`

```c
noxtls_return_t noxtls_tls_connection_set_client_fallback_scsv(noxtls_tls_connection_t *conn, int enable);
```

Client (RFC 7507): include `TLS_FALLBACK_SCSV` in the ClientHello.

These four setters return `NOXTLS_RETURN_SUCCESS` or `NOXTLS_RETURN_NULL`.

## Client authentication

See [Mutual TLS](../guides/mutual-tls.md#unified-api).

### `noxtls_tls_connection_set_request_client_auth`

```c
noxtls_return_t noxtls_tls_connection_set_request_client_auth(noxtls_tls_connection_t *conn, int enable);
```

Server: request a client certificate. Call before accept.

### `noxtls_tls_connection_set_require_client_auth`

```c
noxtls_return_t noxtls_tls_connection_set_require_client_auth(noxtls_tls_connection_t *conn, int enable);
```

Server: require a client certificate. Implies request.

### `noxtls_tls_connection_set_client_cert_rsa`

```c
noxtls_return_t noxtls_tls_connection_set_client_cert_rsa(noxtls_tls_connection_t *conn,
                                                         const uint8_t *cert_der, uint32_t cert_len,
                                                         void *rsa_key);
```

Client: RSA certificate (DER) and key (`rsa_key_t *`) for mutual TLS. Both are borrowed. Call before connect.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`.

### `noxtls_tls_connection_set_client_cert_ecdsa`

```c
noxtls_return_t noxtls_tls_connection_set_client_cert_ecdsa(noxtls_tls_connection_t *conn,
                                                           const uint8_t *cert_der, uint32_t cert_len,
                                                           void *ecc_key);
```

Client: ECDSA certificate and key (`ecc_key_t *`). Same ownership and return codes.

### `noxtls_tls_connection_set_client_cert_mldsa87`

```c
noxtls_return_t noxtls_tls_connection_set_client_cert_mldsa87(noxtls_tls_connection_t *conn,
    const uint8_t *cert_der, uint32_t cert_len, const uint8_t *key, uint32_t key_len);
```

Client: DER certificate and expanded ML-DSA-87 secret key for TLS 1.3. Borrowed. Requires `NOXTLS_FEATURE_ML_DSA`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_INVALID_KEY_SIZE`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_NOT_SUPPORTED`.

### `noxtls_tls_connection_set_tls13_client_cert_chain`

```c
noxtls_return_t noxtls_tls_connection_set_tls13_client_cert_chain(noxtls_tls_connection_t *conn,
    const uint8_t **certs, const uint32_t *cert_lens, uint32_t count);
```

Client: intermediates for the client certificate in leaf-to-root order, leaf excluded. Borrowed. TLS 1.3 only.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_NOT_SUPPORTED`.

## Peer verification

### `noxtls_tls_connection_set_tls13_peer_verify_policy`

```c
noxtls_return_t noxtls_tls_connection_set_tls13_peer_verify_policy(noxtls_tls_connection_t *conn,
    const struct noxtls_x509_verify_policy *policy);
```

Set an application-owned verification policy for the TLS 1.3 peer: the server certificate on a client, the client certificate on a server. Borrowed. A client with a policy does not continue as TLS 1.2 when the server selects it, because the TLS 1.2 client cannot enforce the policy. The connection fails instead.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` once the handshake started; `NOXTLS_RETURN_NOT_SUPPORTED`.

### `noxtls_tls_connection_set_verify_crl`

```c
noxtls_return_t noxtls_tls_connection_set_verify_crl(noxtls_tls_connection_t *conn,
                                                     const noxtls_x509_crl_t *crl);
```

Apply an application-owned CRL list to certificate verification for either negotiated version. Keep the CRL available for the connection lifetime.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` after the version was negotiated.

### `noxtls_tls_connection_set_force_cert_verify_fail`

```c
noxtls_return_t noxtls_tls_connection_set_force_cert_verify_fail(noxtls_tls_connection_t *conn, int enable);
```

Test hook: force peer certificate verification to fail. Do not use in products.

## Protocol options

### `noxtls_tls_connection_set_maximum_record_payload`

```c
noxtls_return_t noxtls_tls_connection_set_maximum_record_payload(
    noxtls_tls_connection_t *conn, uint16_t payload_bytes);
```

Request a bounded plaintext record payload before the handshake. Accepted values are 512, 1024, 2048 and 4096. TLS 1.2 uses the RFC 6066 maximum fragment length, TLS 1.3 uses the RFC 8449 `record_size_limit`. 0 restores the protocol default.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM` for another value; `NOXTLS_RETURN_FAILED` after the version was negotiated.

### `noxtls_tls_connection_set_tls13_session`

```c
noxtls_return_t noxtls_tls_connection_set_tls13_session(
    noxtls_tls_connection_t *conn, const noxtls_tls13_session_t *session);
```

Client: copy TLS 1.3 resumption state to apply when the TLS 1.3 context is created. See [Session resumption](../guides/session-resumption.md#unified-api).

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` on a server or once the handshake started; `NOXTLS_RETURN_NOT_SUPPORTED` in a CNSA 2.0 mode or without TLS 1.3.

### `noxtls_tls_connection_set_cnsa2_mode`

```c
noxtls_return_t noxtls_tls_connection_set_cnsa2_mode(noxtls_tls_connection_t *conn,
                                                     noxtls_tls13_cnsa2_mode_t mode);
```

Select CNSA 2.0 behaviour before starting a TLS 1.3-capable connection. See [noxtls_tls13_set_cnsa2_mode](./tls13.md#noxtls_tls13_set_cnsa2_mode).

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_NOT_SUPPORTED`.

### `noxtls_tls_connection_is_cnsa2`

```c
int noxtls_tls_connection_is_cnsa2(const noxtls_tls_connection_t *conn);
```

**Returns:** 1 if an established connection met the CNSA 2.0 TLS profile, else 0.

### `noxtls_tls_connection_set_hqc_group`

```c
noxtls_return_t noxtls_tls_connection_set_hqc_group(noxtls_tls_connection_t *conn, uint16_t group);
```

Require a private-use HQC group on a TLS 1.3-capable connection. Requires `NOXTLS_FEATURE_HQC`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_NOT_SUPPORTED`.

## Handshake and data

### `noxtls_tls_connection_accept`

```c
noxtls_return_t noxtls_tls_connection_accept(noxtls_tls_connection_t *conn);
```

Server: receive the first record, detect the version from the ClientHello, initialize the TLS 1.2 or TLS 1.3 context and complete the handshake.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_WANT_READ` and `NOXTLS_RETURN_WANT_WRITE` in nonblocking mode; otherwise the error of [noxtls_tls13_accept](./tls13.md#noxtls_tls13_accept) or [noxtls_tls12_accept](./tls12.md#noxtls_tls12_accept).

### `noxtls_tls_connection_connect`

```c
noxtls_return_t noxtls_tls_connection_connect(noxtls_tls_connection_t *conn);
```

Client: run the handshake. With automatic negotiation the client offers TLS 1.3 and TLS 1.2 in one ClientHello and continues as TLS 1.2 only when the server selects it, with the RFC 8446 Section 4.1.3 downgrade check. A failed TLS 1.3 handshake returns its error. It is not retried as a separate TLS 1.2 handshake. With a fixed version only that version is used.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_WANT_READ` and `NOXTLS_RETURN_WANT_WRITE` in nonblocking mode; `NOXTLS_RETURN_NOT_SUPPORTED` when the server selected TLS 1.2 and the configuration does not allow it; otherwise the error of [noxtls_tls13_connect](./tls13.md#noxtls_tls13_connect) or [noxtls_tls12_connect](./tls12.md#noxtls_tls12_connect).

### `noxtls_tls_connection_handshake`

```c
noxtls_return_t noxtls_tls_connection_handshake(noxtls_tls_connection_t *conn);
```

Advance a client or server handshake until it completes, needs input, needs an output flush, or reaches a terminal error. It calls connect for a client and accept for a server. Use it for nonblocking connections. Blocking-mode callers may keep using connect and accept.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_WANT_READ`; `NOXTLS_RETURN_WANT_WRITE`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM` for an unknown role; or a terminal error.

### `noxtls_tls_connection_send`

```c
noxtls_return_t noxtls_tls_connection_send(noxtls_tls_connection_t *conn, const uint8_t *data, uint32_t len);
```

Send application data after the handshake.

**Returns:** `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` before the handshake completed; otherwise the result of [noxtls_tls13_send](./tls13.md#noxtls_tls13_send) or [noxtls_tls12_send](./tls12.md#noxtls_tls12_send).

### `noxtls_tls_connection_recv`

```c
noxtls_return_t noxtls_tls_connection_recv(noxtls_tls_connection_t *conn, uint8_t *buf, uint32_t *len);
```

Receive application data. `len` is the buffer capacity on entry and the bytes read on return. Success with `*len == 0` means the peer sent `close_notify`.

**Returns:** `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` before the handshake completed; otherwise the result of [noxtls_tls13_recv](./tls13.md#noxtls_tls13_recv) or [noxtls_tls12_recv](./tls12.md#noxtls_tls12_recv).

### `noxtls_tls_connection_close`

```c
noxtls_return_t noxtls_tls_connection_close(noxtls_tls_connection_t *conn);
```

Send `close_notify` and move to the closing state.

**Returns:** `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when no handshake started; otherwise the result of the version close function.

## Connection inspection

These accessors expose connection metadata after negotiation. Certificate and identity pointers are borrowed and remain valid only for the connection lifetime. Session identities are opaque cache keys, not application identities.

### `noxtls_tls_connection_get_version`

```c
uint16_t noxtls_tls_connection_get_version(const noxtls_tls_connection_t *conn);
```

**Returns:** `TLS_VERSION_1_2`, `TLS_VERSION_1_3`, or 0 before the handshake completed.

### `noxtls_tls_connection_get_cipher_suite`

```c
uint16_t noxtls_tls_connection_get_cipher_suite(const noxtls_tls_connection_t *conn);
```

**Returns:** the negotiated cipher-suite wire identifier, or 0 before the handshake.

### `noxtls_tls_connection_get_peer_certificate`

```c
noxtls_return_t noxtls_tls_connection_get_peer_certificate(
    const noxtls_tls_connection_t *conn, const uint8_t **certificate_der,
    uint32_t *certificate_length);
```

Borrow the authenticated peer leaf certificate (DER): the server certificate on a client, the client certificate on a server. The length is 0 when the peer presented none.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` before the handshake completed.

### `noxtls_tls_connection_is_resumed`

```c
int noxtls_tls_connection_is_resumed(const noxtls_tls_connection_t *conn);
```

**Returns:** non-zero when the connection used an abbreviated (resumed) handshake.

### `noxtls_tls_connection_get_session_identity`

```c
noxtls_return_t noxtls_tls_connection_get_session_identity(
    const noxtls_tls_connection_t *conn, const uint8_t **identity,
    uint16_t *identity_length);
```

Borrow the opaque session identity issued for a future resumption. Use it only as a cache key.

### `noxtls_tls_connection_get_resumption_identity`

```c
noxtls_return_t noxtls_tls_connection_get_resumption_identity(
    const noxtls_tls_connection_t *conn, const uint8_t **identity,
    uint16_t *identity_length);
```

Borrow the opaque identity that authenticated a resumed session.

Both identity accessors return `NOXTLS_RETURN_SUCCESS`, `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_FAILED` when no identity is available, or `NOXTLS_RETURN_NOT_SUPPORTED`.

### `noxtls_tls_connection_export_keying_material`

```c
noxtls_return_t noxtls_tls_connection_export_keying_material(const noxtls_tls_connection_t *conn,
                                                             const uint8_t *label, uint32_t label_len,
                                                             const uint8_t *context, uint32_t context_len,
                                                             int use_context,
                                                             uint8_t *output, uint32_t output_len);
```

Keying material exporter: RFC 5705 for TLS 1.2, RFC 8446 Section 7.5 for TLS 1.3. Call after the handshake completed.

- `label`, `label_len` (in): exporter label without a terminating NUL.
- `context`, `context_len` (in): optional context.
- `use_context` (in): non-zero mixes the context into the TLS 1.2 seed. TLS 1.3 always hashes the context, which may be empty.
- `output`, `output_len` (out, in): requested keying material.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` before the handshake completes; otherwise the error of the version exporter.

## Security notes

- Call `noxtls_tls_connection_set_sni()` on every client. Without a name the certificate is not checked against a host.
- The default minimum version is TLS 1.2. Lower it only for peers you cannot upgrade.
- A failed handshake wipes the version context, including the recorded alerts.

## See also

- [TLS (common)](./tls.md), [TLS 1.2](./tls12.md), [TLS 1.3](./tls13.md)
- [Return codes](./return_codes.md)
- Guides: [Nonblocking I/O](../guides/nonblocking-io.md), [Error handling](../guides/error-handling.md), [Certificate verification](../guides/certificate-verification.md)

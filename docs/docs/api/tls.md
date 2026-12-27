---
sidebar_position: 14
title: TLS (common)
description: "NoxTLS common TLS API reference: base context, I/O callbacks, nonblocking output queue, alerts, version detection, record protection and extension parsing."
---

# TLS (common)

Shared types, constants, I/O callbacks, record handling, version detection, and extension parsing used by TLS 1.0 to 1.3 and DTLS. Headers: `noxtls_tls_common.h`, `noxtls_tls.h`.

## Types

### tls_context_t

Base TLS context: role (client/server), version, state, user_data, send/recv/time callbacks, I/O mode, and optional pending Client Hello for version negotiation. Initialized with [noxtls_tls_context_init](#noxtls_tls_context_init), freed with [noxtls_tls_context_free](#noxtls_tls_context_free). TLS 1.2/1.3 contexts extend the DTLS base, which contains a `tls_context_t base`.

### tls_record_t

Record container: `type`, `version`, `length`, `data`. Filled by [noxtls_tls_recv_record](#noxtls_tls_recv_record).

### tls_record_header_t

Packed wire-format record header: `type`, `version[2]`, `length[2]`.

### tls_state_t

Connection state: `TLS_STATE_INIT`, `TLS_STATE_HANDSHAKING`, `TLS_STATE_CONNECTED`, `TLS_STATE_CLOSING`, `TLS_STATE_CLOSED`, `TLS_STATE_ERROR`.

### tls_role_t

Role: `TLS_ROLE_CLIENT`, `TLS_ROLE_SERVER`.

### tls_io_mode_t

I/O mode: `TLS_IO_MODE_BLOCKING`, `TLS_IO_MODE_NON_BLOCKING`.

### tls_cipher_suite_t

Cipher suite info: `suite` (ID), `name`, `key_size`, `iv_size`, `mac_size`.

### tls_send_callback_t

```c
typedef int32_t (*tls_send_callback_t)(void *send_user_data, const uint8_t *send_data, uint32_t send_len);
```

Send callback: send `send_len` bytes from `send_data` over the transport.

| Mode | Return value |
|------|--------------|
| Stream, blocking (default) | Exactly `send_len` after all bytes were written. Any other value fails the operation with `NOXTLS_RETURN_FAILED`. |
| Stream, nonblocking | 1 to `send_len` for the bytes accepted (short writes are supported), `TLS_IO_WOULD_BLOCK` (-2) or 0 when the transport cannot accept bytes now, another negative value on error. |
| DTLS | The datagram length, or a negative value on error. |

### tls_recv_callback_t

```c
typedef int32_t (*tls_recv_callback_t)(void *recv_user_data, uint8_t *recv_data, uint32_t recv_len);
```

Receive callback: read into `recv_data`, at most `recv_len` bytes.

| Mode | Return value |
|------|--------------|
| Stream, blocking (default) | Exactly `recv_len` after all bytes were read. The callback must loop over short socket reads. Any other value fails the operation with `NOXTLS_RETURN_FAILED`. |
| Stream, nonblocking | 1 to `recv_len` for the bytes read, `TLS_IO_WOULD_BLOCK` (-2) or 0 when no input is available now (the library returns `NOXTLS_RETURN_WANT_READ`), another negative value on error. Return a negative value, not 0, when the peer closed the connection. |
| DTLS | The length of one whole datagram, 0 when no datagram arrived within your receive timeout (this drives the retransmission timer), or a negative value on error. |

See [Nonblocking I/O](../guides/nonblocking-io.md#the-callback-contract) for examples.

### tls_time_callback_t

```c
typedef uint64_t (*tls_time_callback_t)(void *time_user_data);
```

Optional monotonic time in milliseconds (e.g. for DTLS timeouts and TLS 1.3 ticket age).

### Extension types

- `tls_extension_t`: Generic extension: `type`, `length`, `data`.
- `tls_sni_extension_t`: SNI: `name_type`, `name_len`, `hostname`.
- `tls_supported_groups_extension_t`: Supported groups: `groups`, `count`.
- `tls_key_share_extension_t`: Single key share: `group`, `key_exchange_len`, `key_exchange`.
- `tls_key_share_list_extension_t`: Key share list: `entries`, `count`.
- `tls_signature_algorithms_extension_t`: Signature algorithms: `algorithms`, `count`.
- `tls_alpn_extension_t`: ALPN: `protocols`, `count`.
- `tls_supported_versions_extension_t`: Supported versions: `versions`, `count`.
- `tls_extensions_t`: Parsed extensions container: `extensions`, `count`, plus optional parsed pointers (sni, supported_groups, key_share, signature_algorithms, alpn, supported_versions). Freed with [noxtls_tls_extensions_free](#extension-parsing).

## Constants (summary)

- **Versions:** `TLS_VERSION_1_0` (0x0301) to `TLS_VERSION_1_3` (0x0304).
- **Record types:** `TLS_RECORD_CHANGE_CIPHER_SPEC`, `TLS_RECORD_ALERT`, `TLS_RECORD_HANDSHAKE`, `TLS_RECORD_APPLICATION_DATA`, `TLS_RECORD_ACK`.
- **Handshake types:** e.g. `TLS_HANDSHAKE_CLIENT_HELLO`, `TLS_HANDSHAKE_SERVER_HELLO`, `TLS_HANDSHAKE_CERTIFICATE`, `TLS_HANDSHAKE_FINISHED`, etc.
- **Named groups:** `TLS_NAMED_GROUP_SECP256R1`, `SECP384R1`, `SECP521R1`, `X25519`, `X448`, `TLS_NAMED_GROUP_FFDHE2048`, etc.
- **Cipher suites:** e.g. `TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `TLS_CIPHER_SUITE_AES_128_GCM_SHA256`, `TLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256`, and many others (see header).
- **Alerts:** `TLS_ALERT_LEVEL_WARNING`, `TLS_ALERT_LEVEL_FATAL`; description codes e.g. `TLS_ALERT_CLOSE_NOTIFY`, `TLS_ALERT_UNEXPECTED_MESSAGE`, `TLS_ALERT_HANDSHAKE_FAILURE`, etc.
- **Extension types:** `TLS_EXTENSION_SERVER_NAME`, `TLS_EXTENSION_KEY_SHARE`, `TLS_EXTENSION_SUPPORTED_VERSIONS`, `TLS_EXTENSION_PRE_SHARED_KEY`, etc.
- **Sizes:** `TLS_MAX_RECORD_SIZE`, `TLS_MAX_HANDSHAKE_SIZE`, `TLS_HANDSHAKE_WORKSPACE_SIZE` (configurable via `noxtls_config.h`).

## API

### `noxtls_tls_context_init`

```c
noxtls_return_t noxtls_tls_context_init(tls_context_t *ctx, tls_role_t role, uint16_t version);
```

Initialize base TLS context. `version` is e.g. `TLS_VERSION_1_2` or `TLS_VERSION_1_3`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_NOT_SUPPORTED` when the role is compiled out.

### `noxtls_tls_context_free`

```c
noxtls_return_t noxtls_tls_context_free(tls_context_t *ctx);
```

Free base TLS context and any resources it owns.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`.

### `noxtls_tls_set_io_callbacks`

```c
noxtls_return_t noxtls_tls_set_io_callbacks(tls_context_t *ctx,
                                             tls_send_callback_t send_cb,
                                             tls_recv_callback_t recv_cb,
                                             void *user_data);
```

Set send and receive callbacks and user data. Required before handshake or record I/O.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`. `user_data` is passed back to both callbacks and is not interpreted.

### `noxtls_tls_set_time_callback`

```c
noxtls_return_t noxtls_tls_set_time_callback(tls_context_t *ctx, tls_time_callback_t time_cb);
```

Set optional monotonic time callback (milliseconds).

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`.

### Caller-polled I/O

### `noxtls_tls_set_io_mode`

```c
noxtls_return_t noxtls_tls_set_io_mode(tls_context_t *ctx, tls_io_mode_t mode);
```

Select `TLS_IO_MODE_BLOCKING` (default) or `TLS_IO_MODE_NON_BLOCKING`. In
nonblocking mode, record operations return `NOXTLS_RETURN_WANT_READ` or
`NOXTLS_RETURN_WANT_WRITE` when they need application-driven I/O progress.

### `noxtls_tls_set_io_tx_queue_limit`

```c
noxtls_return_t noxtls_tls_set_io_tx_queue_limit(tls_context_t *ctx, uint32_t limit);
```

Set the maximum encrypted bytes retained across partial writes. The default is
`NOXTLS_TLS_IO_TX_QUEUE_LIMIT` (256 KiB). Choose a bounded value appropriate
for the connection's memory budget.

### `noxtls_tls_flush` and `noxtls_tls_has_pending_output`

```c
noxtls_return_t noxtls_tls_flush(tls_context_t *ctx);
int noxtls_tls_has_pending_output(const tls_context_t *ctx);
```

Call `noxtls_tls_flush()` when the transport becomes writable. It flushes
already-encrypted bytes and never re-encrypts queued application data.
`noxtls_tls_has_pending_output()` reports whether a later writable event still
needs to be handled.

### `noxtls_tls_send_record`

```c
noxtls_return_t noxtls_tls_send_record(tls_context_t *ctx, uint8_t type, const uint8_t *data, uint32_t len);
```

Send one TLS record with the given content type and payload. Uses the context's send callback.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when no callback is set or the transport failed; `NOXTLS_RETURN_INVALID_PARAM` when `len` is too large; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` when the nonblocking output queue is full.

### `noxtls_tls_recv_record`

```c
noxtls_return_t noxtls_tls_recv_record(tls_context_t *ctx, tls_record_t *record);
```

Receive one TLS record into `record`. Caller must not free `record->data` when it is owned by the library's internal buffer; see implementation for ownership.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_WANT_READ` in nonblocking mode; `NOXTLS_RETURN_RECORD_OVERFLOW` for a record above the receive ceiling; `NOXTLS_RETURN_TIMEOUT` for DTLS when no datagram is available.

### `noxtls_tls_send_alert`

```c
noxtls_return_t noxtls_tls_send_alert(tls_context_t *ctx, uint8_t level, uint8_t description);
```

Send an alert record. `level`: `TLS_ALERT_LEVEL_WARNING` or `TLS_ALERT_LEVEL_FATAL`; `description`: e.g. `TLS_ALERT_CLOSE_NOTIFY`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; otherwise the result of sending the record.

### Alert inspection

```c
noxtls_return_t noxtls_tls_get_last_alert_received(const tls_context_t *ctx, noxtls_tls_alert_info_t *alert);
noxtls_return_t noxtls_tls_get_last_alert_sent(const tls_context_t *ctx, noxtls_tls_alert_info_t *alert);
const char *noxtls_tls_return_name(noxtls_return_t rc);
```

`noxtls_tls_get_last_alert_received()` and `noxtls_tls_get_last_alert_sent()` copy the last alert received from the peer, or generated by this endpoint, into `alert`. `alert->valid` is 0 when none was recorded. `level` is `TLS_ALERT_LEVEL_WARNING` or `TLS_ALERT_LEVEL_FATAL` and `description` is a `TLS_ALERT_*` value, as carried on the wire. Pass `&ctx.base.base` of a TLS 1.2 or TLS 1.3 context. They return `NOXTLS_RETURN_SUCCESS` or `NOXTLS_RETURN_NULL`.

`noxtls_tls_return_name()` returns a constant name for a return code, for example `"RECORD_OVERFLOW"` for 27, or `"UNKNOWN"`. The string carries no connection data. See [Error handling](../guides/error-handling.md).

### Record buffer and availability helpers

```c
uint32_t noxtls_tls_record_max(const tls_context_t *ctx);
uint32_t noxtls_tls_record_tx_buffer_size(const tls_context_t *ctx);
uint8_t *noxtls_tls_record_tx_buffer(tls_context_t *ctx, uint32_t *payload_capacity);
int noxtls_tls_client_hello_supported_versions_has(const uint8_t *client_hello,
                                                   uint32_t client_hello_len,
                                                   uint16_t version);
```

| Function | Purpose |
|----------|---------|
| `noxtls_tls_record_max()` | Largest record plaintext of the context: its record budget, else `TLS_MAX_RECORD_SIZE`. |
| `noxtls_tls_record_tx_buffer_size()` | Size in bytes of the context's record transmit buffer. |
| `noxtls_tls_record_tx_buffer()` | Internal: the record transmit buffer, allocated on first use and released by `noxtls_tls_context_free()`, and the payload capacity after the record header. NULL on allocation failure. |
| `noxtls_tls_client_hello_supported_versions_has()` | 1 if a ClientHello (full handshake message: type byte, 3-byte length, body) lists `version` in `supported_versions`, else 0. |

In feature-reduced builds (`NOXTLS_TLS_ALGORITHM_FILTER` is 1 when an algorithm that a built-in cipher suite, signature scheme or named group depends on is compiled out), three more helpers report whether a code point is usable. A client never offers, and a server never selects or accepts, a code point whose algorithm is unavailable.

| Function | Returns 1 when |
|----------|----------------|
| `noxtls_tls_cipher_suite_is_available(uint16_t cipher_suite)` | Every algorithm the suite needs is compiled in. |
| `noxtls_tls_signature_scheme_is_available(uint16_t sig_scheme)` | The signature algorithm and hash of the scheme are compiled in. |
| `noxtls_tls_named_group_is_available(uint16_t named_group)` | The key exchange of the group is compiled in. |

`noxtls_tls_note_alert_received()`, `noxtls_tls_note_alert_sent()` and `noxtls_tls12_open_record()` are internal library helpers that are declared in the header. Applications do not call them.

### `noxtls_tls_set_record_dump_file`

```c
void noxtls_tls_set_record_dump_file(const uint8_t *path);
```

Set a file path for a debugging record dump. The dump code is built only with `NOXTLS_TLS_RECORD_DUMP=1` (default 0). In 0.4.0 the record layer does not write any records to the file, so do not rely on this call for traces. Do not enable the option in production builds.

### `noxtls_tls_detect_version`

```c
noxtls_return_t noxtls_tls_detect_version(tls_context_t *base_ctx, uint16_t *detected_version,
                                           uint8_t **client_hello_data, uint32_t *client_hello_len);
```

Inspect the first received record (Client Hello) and detect TLS version. Optionally return a pointer to the Client Hello data and length. Used by servers for version negotiation.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_WANT_READ` and `NOXTLS_RETURN_WANT_WRITE` in nonblocking mode (call again); `NOXTLS_RETURN_BAD_DATA`, `NOXTLS_RETURN_TLS_ERROR`, `NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER` or `NOXTLS_RETURN_RECORD_OVERFLOW` for a malformed first flight; `NOXTLS_RETURN_NOT_SUPPORTED` for a version this build does not offer; `NOXTLS_RETURN_FAILED`.

### `tls_accept_auto`

```c
noxtls_return_t tls_accept_auto(tls_context_t *base_ctx,
                                const void *tls10_ctx, const void *tls11_ctx,
                                tls12_context_t *tls12_ctx, tls13_context_t *tls13_ctx,
                                uint16_t *negotiated_version);
```

Accept a connection with automatic version negotiation. The first record (Client Hello) must already be in the base context (e.g. via recv). Optional `tls10_ctx`/`tls11_ctx` may be NULL; a client that negotiates TLS 1.0 or 1.1 when the matching slot is NULL gets a `protocol_version` alert and the call returns `NOXTLS_RETURN_NOT_SUPPORTED` (a NULL TLS 1.1 slot no longer runs the handshake on a temporary context). `tls12_ctx` and `tls13_ctx` must be initialized and configured. On success, the appropriate context (TLS 1.2 or 1.3) has completed the handshake; `negotiated_version` is set.

**Returns:** a [return code](./return_codes.md). `NOXTLS_RETURN_SUCCESS` on success.

### `noxtls_tls_verify_certificate_signature`

```c
noxtls_return_t noxtls_tls_verify_certificate_signature(const void *cert, const void *issuer);
```

Verify certificate signature against issuer. Requires X.509 support. `cert` and `issuer` are parsed certificate pointers (e.g. `x509_certificate_t*`).

**Returns:** `NOXTLS_RETURN_SUCCESS` when the signature verifies; `NOXTLS_RETURN_NULL`; otherwise the result of `noxtls_x509_certificate_verify_signature()`. Both arguments are `x509_certificate_t *`.

### Record encryption/decryption (TLS 1.2)

Declared in `noxtls_tls_common.h`, implemented when using TLS 1.2:

- `noxtls_tls12_encrypt_record`: Encrypt plaintext into an encrypted record.
- `noxtls_tls12_decrypt_record`: Decrypt an encrypted record to plaintext.

See [TLS 1.2 API](./tls12.md) for context and usage.

### Record encryption/decryption (TLS 1.3)

Declared in `noxtls_tls_common.h`, implemented when using TLS 1.3:

- `noxtls_tls13_encrypt_record`: Encrypt application/handshake plaintext.
- `noxtls_tls13_encrypt_record_early`: Encrypt 0-RTT early data.
- `noxtls_tls13_decrypt_record`: Decrypt a TLS 1.3 record.
- `noxtls_tls13_decrypt_record_early`: Decrypt 0-RTT early data.
- `noxtls_tls13_send_dtls13_encrypted_record`: Send one DTLS 1.3 encrypted record (unified header).
- `noxtls_tls13_decrypt_dtls13_record`: Decrypt one DTLS 1.3 record.
- `noxtls_tls13_dtls13_record_size`: Length of first DTLSCiphertext in a buffer.

See [TLS 1.3 API](./tls13.md) for context and usage.

### Extension parsing

```c
noxtls_return_t noxtls_tls_parse_extensions(const uint8_t *data, uint32_t data_len, tls_extensions_t *extensions);
noxtls_return_t noxtls_tls_extensions_free(tls_extensions_t *extensions);
noxtls_return_t noxtls_tls_find_extension(tls_extensions_t *extensions, uint16_t type, tls_extension_t **extension);
```

Parse extension list into `tls_extensions_t`; free with `noxtls_tls_extensions_free`. Find one extension by type with `noxtls_tls_find_extension`.

Single-extension parsers (return parsed data into the given struct):

- `noxtls_tls_parse_extension_sni`: SNI.
- `noxtls_tls_parse_extension_supported_groups`: Supported groups.
- `noxtls_tls_parse_extension_key_share`: Key share list.
- `noxtls_tls_parse_extension_signature_algorithms`: Signature algorithms.
- `noxtls_tls_parse_extension_alpn`: ALPN.
- `noxtls_tls_parse_extension_supported_versions`: Supported versions.

**Returns:** a [return code](./return_codes.md). `NOXTLS_RETURN_SUCCESS` on success.

### ALPN helpers

```c
noxtls_tls_alpn_status_t noxtls_tls_alpn_server_process(tls_extensions_t *extensions,
                                                        const uint8_t * const *server_protocols,
                                                        uint32_t server_count,
                                                        uint8_t *selected,
                                                        uint32_t selected_cap,
                                                        uint16_t *selected_len);
uint32_t noxtls_tls_alpn_write_selected_extension(const uint8_t *protocol,
                                                  uint16_t protocol_len,
                                                  uint8_t *buf,
                                                  uint32_t buf_cap);
noxtls_return_t noxtls_tls_parse_server_extensions(const uint8_t *data, uint32_t data_len,
    tls_extensions_t *extensions);
```

`noxtls_tls_alpn_server_process()` selects an ALPN protocol from parsed ClientHello extensions, in server preference order. `server_protocols` is an array of NUL-terminated names. The selected name is written to `selected` (capacity `selected_cap`, at most `NOXTLS_TLS_ALPN_MAX_PROTOCOL_LEN`, 255, bytes) and its length to `selected_len`. It returns `NOXTLS_TLS_ALPN_STATUS_NONE` (client did not offer ALPN), `NOXTLS_TLS_ALPN_STATUS_NEGOTIATED`, `NOXTLS_TLS_ALPN_STATUS_DECODE_ERROR` or `NOXTLS_TLS_ALPN_STATUS_NO_OVERLAP`.

`noxtls_tls_alpn_write_selected_extension()` writes an RFC 7301 ALPN extension for one selected protocol and returns the bytes written, or 0 on error.

`noxtls_tls_parse_server_extensions()` parses a server extension list. Unlike `noxtls_tls_parse_extensions()`, it accepts only the empty server-name acknowledgment (RFC 6066 Section 3). Release the result with `noxtls_tls_extensions_free()`.

## See also

- [TLS (unified)](./tls_unified.md), [TLS 1.2](./tls12.md), [TLS 1.3](./tls13.md), [DTLS](./dtls.md)
- [Return codes](./return_codes.md)
- [Nonblocking I/O](../guides/nonblocking-io.md)

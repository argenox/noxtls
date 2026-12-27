---
sidebar_position: 15
title: TLS 1.0
description: "NoxTLS TLS 1.0 API reference: legacy wrappers over the TLS 1.2 context, with the security limits of TLS 1.0."
---

# TLS 1.0

TLS 1.0 API wrappers over the shared TLS 1.2-style context. Header: `noxtls_tls10.h`.

:::danger Deprecated and insecure
TLS 1.0 is deprecated and should not be used for new deployments. It is considered cryptographically weak by modern security standards and fails many compliance baselines.
:::

## Usage guidance

TLS 1.0 CBC uses the last ciphertext block of the previous record as the next IV, which an observer knows in advance (the BEAST precondition). NoxTLS therefore sends every application write on a TLS 1.0 connection as two records, in both roles: the first byte, then the rest (1/n-1 record splitting). Peers receive the same byte stream; only the record boundaries differ.

- Use TLS 1.0 only for controlled legacy interoperability where migration is not yet possible.
- Restrict exposure (segmented networks, allowlisted peers, short-term exception windows).
- Prefer upgrading peers to TLS 1.2 or TLS 1.3 as the primary remediation path.

## Types

### `tls10_context_t`

Alias of `tls12_context_t` specialized for TLS 1.0 operation.

## Header and enablement

Header: `noxtls_tls10.h`. The functions exist only when the library is built with `NOXTLS_FEATURE_TLS10=1`. It is off by default.

## API

Every function is a thin wrapper over the TLS 1.2 function of the same name and returns the same codes. The configuration setters of the [TLS 1.2 API](./tls12.md) apply to a `tls10_context_t` unchanged, because it is the same type.

### Core lifecycle and I/O

#### `noxtls_tls10_context_init`

```c
noxtls_return_t noxtls_tls10_context_init(tls10_context_t *ctx, tls_role_t role);
```

Initialize a context for TLS 1.0. `role` is `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`. Set I/O callbacks on `ctx->base.base` before the handshake.

**Returns:** as [noxtls_tls12_context_init_with_version](./tls12.md#noxtls_tls12_context_init_with_version).

#### `noxtls_tls10_context_free`

```c
noxtls_return_t noxtls_tls10_context_free(tls10_context_t *ctx);
```

Free the context and wipe its secrets.

**Returns:** as [noxtls_tls12_context_free](./tls12.md#noxtls_tls12_context_free).

#### `noxtls_tls10_connect`

```c
noxtls_return_t noxtls_tls10_connect(tls10_context_t *ctx);
```

Run the client handshake.

**Returns:** as [noxtls_tls12_connect](./tls12.md#noxtls_tls12_connect).

#### `noxtls_tls10_accept`

```c
noxtls_return_t noxtls_tls10_accept(tls10_context_t *ctx);
```

Run the server handshake. Set the server certificate and key first.

**Returns:** as [noxtls_tls12_accept](./tls12.md#noxtls_tls12_accept).

#### `noxtls_tls10_send`

```c
noxtls_return_t noxtls_tls10_send(tls10_context_t *ctx, const uint8_t *data, uint32_t len);
```

Send `len` bytes of application data.

**Returns:** as [noxtls_tls12_send](./tls12.md#noxtls_tls12_send).

#### `noxtls_tls10_recv`

```c
noxtls_return_t noxtls_tls10_recv(tls10_context_t *ctx, uint8_t *data, uint32_t *len);
```

Receive application data. `len` is the buffer capacity on entry and the bytes read on return.

**Returns:** as [noxtls_tls12_recv](./tls12.md#noxtls_tls12_recv).

#### `noxtls_tls10_close`

```c
noxtls_return_t noxtls_tls10_close(tls10_context_t *ctx);
```

Send `close_notify`.

**Returns:** as [noxtls_tls12_close](./tls12.md#noxtls_tls12_close).

### Client handshake steps

Called in this order by the connect function. Each takes the context and returns `noxtls_return_t`.

```c
noxtls_return_t noxtls_tls10_send_client_hello(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_recv_server_hello(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_recv_certificate(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_recv_server_key_exchange(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_recv_server_hello_done(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_send_client_key_exchange(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_send_change_cipher_spec(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_send_finished(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_recv_change_cipher_spec(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_recv_finished(tls10_context_t *ctx);
```

### Server handshake steps

Called in this order by the accept function. Each takes the context and returns `noxtls_return_t`.

```c
noxtls_return_t noxtls_tls10_recv_client_hello(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_send_server_hello(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_send_certificate(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_send_server_key_exchange(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_send_server_hello_done(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_recv_client_key_exchange(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_recv_change_cipher_spec_client(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_recv_finished_client(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_send_change_cipher_spec_server(tls10_context_t *ctx);
noxtls_return_t noxtls_tls10_send_finished_server(tls10_context_t *ctx);
```

For shared structures and record constants, see [TLS (common)](./tls.md).


---
sidebar_position: 16
title: TLS 1.1
description: "NoxTLS TLS 1.1 API reference: legacy wrappers over the TLS 1.2 context, with the security limits of TLS 1.1."
---

# TLS 1.1

TLS 1.1 API wrappers over the shared TLS 1.2-style context. Header: `noxtls_tls11.h`.

:::danger Deprecated and insecure
TLS 1.1 is deprecated and should not be used for new deployments. It is widely disabled by modern platforms and does not meet current best-practice security requirements.
:::

## Usage guidance

- Use TLS 1.1 only for temporary compatibility with legacy peers that cannot yet move forward.
- Minimize scope and lifetime of any TLS 1.1 exception in production.
- Plan migration to TLS 1.2 or TLS 1.3 as soon as possible.

## Types

### `tls11_context_t`

Alias of `tls12_context_t` specialized for TLS 1.1 operation.

## Header and enablement

Header: `noxtls_tls11.h`. The functions exist only when the library is built with `NOXTLS_FEATURE_TLS11=1`. It is off by default.

## API

Every function is a thin wrapper over the TLS 1.2 function of the same name and returns the same codes. The configuration setters of the [TLS 1.2 API](./tls12.md) apply to a `tls11_context_t` unchanged, because it is the same type.

### Core lifecycle and I/O

#### `noxtls_tls11_context_init`

```c
noxtls_return_t noxtls_tls11_context_init(tls11_context_t *ctx, tls_role_t role);
```

Initialize a context for TLS 1.1. `role` is `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`. Set I/O callbacks on `ctx->base.base` before the handshake.

**Returns:** as [noxtls_tls12_context_init_with_version](./tls12.md#noxtls_tls12_context_init_with_version).

#### `noxtls_tls11_context_free`

```c
noxtls_return_t noxtls_tls11_context_free(tls11_context_t *ctx);
```

Free the context and wipe its secrets.

**Returns:** as [noxtls_tls12_context_free](./tls12.md#noxtls_tls12_context_free).

#### `noxtls_tls11_connect`

```c
noxtls_return_t noxtls_tls11_connect(tls11_context_t *ctx);
```

Run the client handshake.

**Returns:** as [noxtls_tls12_connect](./tls12.md#noxtls_tls12_connect).

#### `noxtls_tls11_accept`

```c
noxtls_return_t noxtls_tls11_accept(tls11_context_t *ctx);
```

Run the server handshake. Set the server certificate and key first.

**Returns:** as [noxtls_tls12_accept](./tls12.md#noxtls_tls12_accept).

#### `noxtls_tls11_send`

```c
noxtls_return_t noxtls_tls11_send(tls11_context_t *ctx, const uint8_t *data, uint32_t len);
```

Send `len` bytes of application data.

**Returns:** as [noxtls_tls12_send](./tls12.md#noxtls_tls12_send).

#### `noxtls_tls11_recv`

```c
noxtls_return_t noxtls_tls11_recv(tls11_context_t *ctx, uint8_t *data, uint32_t *len);
```

Receive application data. `len` is the buffer capacity on entry and the bytes read on return.

**Returns:** as [noxtls_tls12_recv](./tls12.md#noxtls_tls12_recv).

#### `noxtls_tls11_close`

```c
noxtls_return_t noxtls_tls11_close(tls11_context_t *ctx);
```

Send `close_notify`.

**Returns:** as [noxtls_tls12_close](./tls12.md#noxtls_tls12_close).

### Client handshake steps

Called in this order by the connect function. Each takes the context and returns `noxtls_return_t`.

```c
noxtls_return_t noxtls_tls11_send_client_hello(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_recv_server_hello(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_recv_certificate(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_recv_server_key_exchange(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_recv_server_hello_done(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_send_client_key_exchange(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_send_change_cipher_spec(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_send_finished(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_recv_change_cipher_spec(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_recv_finished(tls11_context_t *ctx);
```

### Server handshake steps

Called in this order by the accept function. Each takes the context and returns `noxtls_return_t`.

```c
noxtls_return_t noxtls_tls11_recv_client_hello(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_send_server_hello(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_send_certificate(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_send_server_key_exchange(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_send_server_hello_done(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_recv_client_key_exchange(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_recv_change_cipher_spec_client(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_recv_finished_client(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_send_change_cipher_spec_server(tls11_context_t *ctx);
noxtls_return_t noxtls_tls11_send_finished_server(tls11_context_t *ctx);
```

For shared structures and record constants, see [TLS (common)](./tls.md).


---
sidebar_position: 3
title: Your first TLS client
description: A complete TLS 1.3 client in C with NoxTLS. Covers I/O callbacks, the trust store, SNI, the handshake, sending and receiving, and the unified API.
keywords:
  - tls client
  - tutorial
  - tls13
  - trust store
  - io callbacks
---

# Your first TLS client

This tutorial builds a TLS client that connects to an HTTPS server, verifies its certificate, sends one request and prints the response. The program is about 300 lines with the socket code, and it runs on Linux, macOS and Windows.

The code on this page is the file [`applications/examples/tls_client_min/main.c`](https://github.com/argenox/noxtls/blob/master/applications/examples/tls_client_min/main.c). It is compiled on every CI platform with the rest of the samples, so it always matches the library.

## Before you start

Build the library as described in the [Quickstart](./quickstart.md). The build also produces this example:

```bash
./build/applications/examples/tls_client_min/tls_client_min letsencrypt.org 443 isrgrootx1.pem
```

The arguments are the host, the port and a CA certificate file. The Quickstart shows how to download `isrgrootx1.pem`. The output starts like this:

```text
TLS 1.3 handshake complete, cipher suite 0x1301
HTTP/1.1 200 OK
```

With a multi-configuration generator such as Visual Studio the executable is in a `Release` or `Debug` subdirectory.

## The headers

```c
#include "noxtls_common.h"      /* noxtls_return_t and the NOXTLS_RETURN_ codes */
#include "noxtls_tls_common.h"  /* I/O callbacks, tls_context_t, TLS_ROLE_CLIENT */
#include "noxtls_tls13.h"       /* tls13_context_t and the noxtls_tls13_ functions */
#include "noxtls_tls_unified.h" /* noxtls_tls_connection_t (only for the unified API) */
#include "noxtls_x509.h"        /* certificates and the trust store */
```

The CMake target `noxtls_tls` adds the include directories, so the header names need no path.

## Step 1: I/O callbacks

NoxTLS never touches a socket. It calls two functions that you provide: one to send bytes and one to receive bytes. The last argument of `noxtls_tls_set_io_callbacks()` is passed back to both as `user_data`. Here it points to the socket.

```c
/* The library calls these to move TLS records. In blocking mode (the default)
 * each call must transfer exactly len bytes: return len on success and a
 * negative value on error or end of stream. */
static int32_t send_cb(void *user_data, const uint8_t *data, uint32_t len)
{
    socket_t sock = *(const socket_t *)user_data;
    uint32_t done = 0U;

    while(done < len) {
        int n = (int)send(sock, (const char *)&data[done], (int)(len - done), 0);
        if(n <= 0) {
            return -1;
        }
        done += (uint32_t)n;
    }
    return (int32_t)done;
}

static int32_t recv_cb(void *user_data, uint8_t *data, uint32_t len)
{
    socket_t sock = *(const socket_t *)user_data;
    uint32_t done = 0U;

    while(done < len) {
        int n = (int)recv(sock, (char *)&data[done], (int)(len - done), 0);
        if(n <= 0) {
            return -1;
        }
        done += (uint32_t)n;
    }
    return (int32_t)done;
}
```

The contract in blocking mode, which is the default:

| Callback | Must do | Return value |
|----------|---------|--------------|
| Send | Write all `len` bytes | `len` on success, negative on error |
| Receive | Read exactly `len` bytes, waiting if needed | `len` on success, negative on error or end of stream |

A plain `recv()` can return fewer bytes than requested, so the callback loops. A receive callback that returns a short count makes the handshake fail with `NOXTLS_RETURN_FAILED`.

If your transport cannot block, switch the context to `TLS_IO_MODE_NON_BLOCKING`. The callbacks may then return partial counts or `TLS_IO_WOULD_BLOCK`. See [Nonblocking I/O](../guides/nonblocking-io.md).

## Step 2: the trust store

A client must know which certificate authorities it trusts. NoxTLS has no built-in list. You load the CA certificates you need and install them as the global trust store before the first handshake.

```c
/* Install one CA certificate (PEM or DER file) as the global trust store.
 * The store keeps its own copy, so the local objects are freed here. */
static noxtls_return_t load_trust_anchor(const char *ca_file)
{
    x509_certificate_t ca;
    x509_certificate_chain_t anchors;
    noxtls_return_t rc;

    noxtls_x509_certificate_init(&ca);
    rc = noxtls_x509_certificate_load_file(&ca, (const uint8_t *)ca_file);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_x509_certificate_chain_init(&anchors);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_certificate_chain_add(&anchors, &ca);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_x509_trust_store_set(&anchors);
        }
        noxtls_x509_certificate_chain_free(&anchors);
    }
    noxtls_x509_certificate_free(&ca);
    return rc;
}
```

Points to note:

- `noxtls_x509_certificate_load_file()` accepts PEM and DER. On a device without a file system use `noxtls_x509_certificate_parse_der()` on a certificate stored in flash.
- `noxtls_x509_trust_store_set()` copies the anchors, so the local `ca` and `anchors` objects are freed right away. To trust more than one CA, add each certificate to the chain before the call.
- `noxtls_x509_trust_store_set_der_nocopy()` installs DER certificates without copying them. Use it when the certificates live in flash and RAM is tight.
- `noxtls_x509_trust_store_clear()` releases the store at shutdown.
- With an empty trust store the handshake fails with `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED`. There is no insecure default.

[Certificate verification](../guides/certificate-verification.md) covers per-connection policies, CRLs and the time source.

## Step 3: handshake and data

One `tls13_context_t` holds one connection. The function below receives a connected TCP socket and the host name.

```c
/* TLS 1.3 API: one tls13_context_t per connection. */
static int fetch_tls13(socket_t *sock, const char *host)
{
    tls13_context_t ctx;
    noxtls_return_t rc;
    char request[512];
    uint8_t buf[2048];
    uint32_t request_len;
    int result = 1;

    rc = noxtls_tls13_context_init(&ctx, TLS_ROLE_CLIENT);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("noxtls_tls13_context_init failed: %d\n", (int)rc);
        return 1;
    }

    /* SNI and the name checked against the certificate. The context keeps the
     * pointer, not a copy: host must stay valid until the context is freed. */
    ctx.server_name = (const uint8_t *)host;
    ctx.server_name_len = (uint16_t)strlen(host);

    rc = noxtls_tls_set_io_callbacks(&ctx.base.base, send_cb, recv_cb, sock);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls13_connect(&ctx);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        /* The step name tells you which handshake message failed. */
        printf("TLS 1.3 handshake failed: %d (%s)\n", (int)rc,
               (const char *)noxtls_tls13_last_connect_fail_step());
        (void)noxtls_tls13_context_free(&ctx);
        return 1;
    }
    printf("TLS 1.3 handshake complete, cipher suite 0x%04X\n", (unsigned)ctx.cipher_suite);

    request_len = build_request(request, sizeof(request), host);
    rc = noxtls_tls13_send(&ctx, (const uint8_t *)request, request_len);
    while(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t len = (uint32_t)sizeof(buf); /* in: capacity, out: bytes read */

        rc = noxtls_tls13_recv(&ctx, buf, &len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            break; /* transport error or fatal alert: the response is incomplete */
        }
        if(len > 0U) {
            (void)fwrite(buf, 1U, (size_t)len, stdout);
        } else if(ctx.base.base.state == TLS_STATE_CLOSING) {
            result = 0; /* peer sent close_notify: the response is complete */
            break;
        } else {
            /* empty record, keep reading */
        }
    }
    if(result != 0) {
        printf("\nTLS transfer failed: %d\n", (int)rc);
    }

    (void)noxtls_tls13_close(&ctx);
    (void)noxtls_tls13_context_free(&ctx);
    return result;
}
```

What each part does:

- `noxtls_tls13_context_init()` prepares the context for the client role. Every context that was initialized must be released with `noxtls_tls13_context_free()`, also after a failed handshake.
- `server_name` is sent as the SNI extension and is the name that the server certificate must match. The context stores the pointer and does not copy the string, so the string must stay valid until the context is freed. If you leave `server_name` unset, the certificate chain is still verified but the host name is not checked. Always set it.
- `noxtls_tls_set_io_callbacks()` takes the base context, `&ctx.base.base`.
- `noxtls_tls13_connect()` runs the whole handshake. It returns `NOXTLS_RETURN_SUCCESS` or an error code. `noxtls_tls13_last_connect_fail_step()` names the handshake step that failed, which is useful in a log.
- `noxtls_tls13_send()` encrypts and sends application data.
- `noxtls_tls13_recv()` takes the buffer capacity in `len` and returns the number of bytes read in `len`. A successful call with `len` equal to 0 and the state `TLS_STATE_CLOSING` means the server sent `close_notify`, which is the normal end of the stream. An error before that means the data may be truncated.
- `noxtls_tls13_close()` sends `close_notify` to the server.

Return codes you are likely to see while developing:

| Code | Meaning |
|------|---------|
| `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED` (21) | The server certificate does not chain to the trust store, or it violates a certificate policy |
| `NOXTLS_RETURN_FAILED` (1) at step `recv_certificate_verify` | The certificate does not match `server_name`, or the handshake signature is wrong |
| `NOXTLS_RETURN_NEGOTIATED_TLS12` (33) at step `recv_server_hello` | The server only supports TLS 1.2. Use the unified API in step 4 |

[Error handling and return codes](../guides/error-handling.md) explains every code and how to get details about a certificate failure.

## Step 4: the same client with the unified API

`noxtls_tls_connection_t` wraps a TLS 1.3 and a TLS 1.2 context. A client offers TLS 1.3 first and falls back to TLS 1.2 when the server does not support it. Use it when you must talk to servers you do not control.

```c
/* Unified API: one noxtls_tls_connection_t that offers TLS 1.3 and falls back
 * to TLS 1.2 when the server does not support it. */
static int fetch_unified(socket_t *sock, const char *host)
{
    noxtls_tls_connection_t conn;
    noxtls_return_t rc;
    char request[512];
    uint8_t buf[2048];
    uint32_t request_len;
    int result = 1;

    rc = noxtls_tls_connection_init(&conn, TLS_ROLE_CLIENT);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("noxtls_tls_connection_init failed: %d\n", (int)rc);
        return 1;
    }
    rc = noxtls_tls_connection_set_sni(&conn, (const uint8_t *)host, (uint16_t)strlen(host));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_set_io_callbacks(&conn, send_cb, recv_cb, sock);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_connect(&conn);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("TLS handshake failed: %d\n", (int)rc);
        (void)noxtls_tls_connection_free(&conn);
        return 1;
    }
    printf("Handshake complete, version 0x%04X, cipher suite 0x%04X\n",
           (unsigned)noxtls_tls_connection_get_version(&conn),
           (unsigned)noxtls_tls_connection_get_cipher_suite(&conn));

    request_len = build_request(request, sizeof(request), host);
    rc = noxtls_tls_connection_send(&conn, (const uint8_t *)request, request_len);
    while(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t len = (uint32_t)sizeof(buf);
        tls_state_t state;

        rc = noxtls_tls_connection_recv(&conn, buf, &len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        state = (conn.is_tls13 != 0U) ? conn.ver.tls13.base.base.state
                                      : conn.ver.tls12.base.base.state;
        if(len > 0U) {
            (void)fwrite(buf, 1U, (size_t)len, stdout);
        } else if(state == TLS_STATE_CLOSING) {
            result = 0;
            break;
        } else {
            /* empty record, keep reading */
        }
    }
    if(result != 0) {
        printf("\nTLS transfer failed: %d\n", (int)rc);
    }

    (void)noxtls_tls_connection_close(&conn);
    (void)noxtls_tls_connection_free(&conn);
    return result;
}
```

Run the example with a fourth argument to use this path:

```bash
./build/applications/examples/tls_client_min/tls_client_min letsencrypt.org 443 isrgrootx1.pem unified
```

`noxtls_tls_connection_set_version_range()` restricts the versions, and `noxtls_tls_connection_init_version()` pins one version. The trust store and the callbacks are the same as in the TLS 1.3 version.

## Build it in your own project

Add NoxTLS as a subdirectory and link `noxtls_tls`. That one target brings its include directories and every library it depends on.

```cmake
cmake_minimum_required(VERSION 3.10)
project(my_client C)

set(BUILD_APPLICATIONS OFF CACHE BOOL "" FORCE)
set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(path/to/noxtls noxtls)

add_executable(my_client my_client.c)
target_link_libraries(my_client PRIVATE noxtls_tls)
if(WIN32)
  target_link_libraries(my_client PRIVATE ws2_32)
endif()
```

This is the link set that was verified for this page with GCC on Windows. If your build system does not use CMake, link these archives in this order: `noxtls_tls`, `noxtls_kdf`, `noxtls_mac`, `noxtls_cert`, `noxtls_pkc`, `noxtls_drbg`, `noxtls_encryption`, `noxtls_hash`, `noxtls_common`, `noxtls_certificates`, `noxtls_utility`. Compile your sources with the same `NOXTLS_` definitions as the library. The CMake targets do this for you.

## Move it to a device

The TLS code does not change on an embedded target. You replace three things:

1. The socket calls in the callbacks. Use lwIP, Zephyr sockets or your modem driver. [`ports/esp-idf/examples/tls_client/main/main.c`](https://github.com/argenox/noxtls/blob/master/ports/esp-idf/examples/tls_client/main/main.c) shows the same call sequence on lwIP. Write the receive callback as a loop, as in step 1.
2. The certificate source. Parse a DER array from flash instead of loading a file.
3. Entropy and time. A host build uses the operating system. A device must provide an entropy source and, for certificate validity checks, a clock. See [Entropy and RNG](../guides/entropy.md) and [Port to your platform](./port-to-platform.md).

To reduce flash and RAM, start from the [Footprint tuning](../guides/footprint-tuning.md) recipe.

## Next step

Write the other side of the connection in [Your first TLS server](./https-server.md).

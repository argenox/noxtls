---
sidebar_position: 4
title: Your first TLS server
description: A complete TLS 1.3 server in C with NoxTLS. Loads an ECDSA certificate and key, accepts connections and answers one HTTP request per connection.
keywords:
  - tls server
  - https
  - tutorial
  - certificate
  - ecdsa
---

# Your first TLS server

This tutorial builds a TLS 1.3 server that listens on a TCP port, authenticates with an ECDSA certificate and answers each connection with a short HTTP response. You can test it with the client from the previous page, with `curl` or with a browser.

The code on this page is the file [`applications/examples/tls_server_min/main.c`](https://github.com/argenox/noxtls/blob/master/applications/examples/tls_server_min/main.c). It is compiled on every CI platform.

## Run it first

Build the library as described in the [Quickstart](./quickstart.md). Then create a certificate and an EC private key for `localhost`:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout server.key -out server.crt -days 365 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:FALSE"
```

The two `-addext` options matter. NoxTLS clients match the host name against the subject alternative name, and they reject a server certificate that is marked as a CA. `openssl req -x509` marks the certificate as a CA unless you set `CA:FALSE`. The `-addext` option needs OpenSSL 1.1.1 or newer. The [HTTPS server sample](../applications/app_https_server.md#create-a-test-certificate) page shows the same certificate made with a configuration file, with RSA.

Start the server:

```bash
./build/applications/examples/tls_server_min/tls_server_min 8443 server.crt server.key
```

Connect from a second terminal with any of these:

```bash
./build/applications/examples/tls_client_min/tls_client_min localhost 8443 server.crt
./binary/https_client https://localhost:8443/ tls13 --ca server.crt
curl --cacert server.crt https://localhost:8443/
```

Each prints `Hello from NoxTLS.` and the server logs one line per handshake:

```text
Listening on https://127.0.0.1:8443/
TLS 1.3 handshake complete, cipher suite 0x1301
```

## Step 1: load the certificate and the key

The server needs its certificate in DER form and the matching private key as an `ecc_key_t`. Both are loaded once at start-up and shared by all connections.

```c
/* Parse the certificate once. cert.raw_data_owned is the DER encoding the
 * server sends; it stays valid until noxtls_x509_certificate_free(). */
noxtls_x509_certificate_init(&cert);
(void)noxtls_x509_private_key_init(&key_file);
memset(&key, 0, sizeof(key));

rc = noxtls_x509_certificate_load_file(&cert, (const uint8_t *)argv[2]);
if(rc != NOXTLS_RETURN_SUCCESS) {
    printf("Cannot load certificate %s: %d\n", argv[2], (int)rc);
    return 1;
}
rc = noxtls_x509_private_key_load_file(&key_file, (const uint8_t *)argv[3]);
if((rc == NOXTLS_RETURN_SUCCESS) && (key_file.key_type != X509_PRIVATE_KEY_ECC)) {
    rc = NOXTLS_RETURN_NOT_SUPPORTED; /* this example signs with ECDSA only */
}
if(rc == NOXTLS_RETURN_SUCCESS) {
    rc = noxtls_x509_private_key_to_ecc_key(&key_file, &key);
}
(void)noxtls_x509_private_key_free(&key_file); /* key now holds the scalar */
if(rc != NOXTLS_RETURN_SUCCESS) {
    printf("Cannot load EC private key %s: %d\n", argv[3], (int)rc);
    noxtls_x509_certificate_free(&cert);
    return 1;
}
```

Points to note:

- `noxtls_x509_certificate_load_file()` and `noxtls_x509_private_key_load_file()` accept PEM and DER. On a device, call `noxtls_x509_certificate_parse_der()` and `noxtls_x509_private_key_parse_der()` on arrays stored in flash.
- After parsing, `cert.raw_data_owned` points to the DER encoding and `cert.raw_data_len` is its length. The buffer belongs to `cert` and is released by `noxtls_x509_certificate_free()`.
- `noxtls_x509_private_key_to_ecc_key()` converts the parsed key file into the key object that the signing code uses. Release it with `noxtls_ecc_key_free()` when the server stops.
- The example expects an unencrypted key file. For a password-protected PEM key, read the file yourself and call `noxtls_x509_private_key_parse_pem_with_password()`.

## Step 2: serve one connection

The I/O callbacks are the same as in [Your first TLS client](./tls-client.md#step-1-io-callbacks). The function below receives an accepted TCP socket.

```c
/* Handle one accepted TCP connection. cert_der and key are shared by every
 * connection and are only borrowed by the context: they must outlive it. */
static int serve_one(socket_t *client, uint8_t *cert_der, uint32_t cert_len, ecc_key_t *key)
{
    static const char response[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 19\r\n"
        "Connection: close\r\n"
        "\r\n"
        "Hello from NoxTLS.\n";
    tls13_context_t ctx;
    noxtls_return_t rc;
    uint8_t request[2048];
    uint32_t used = 0U;

    rc = noxtls_tls13_context_init(&ctx, TLS_ROLE_SERVER);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("noxtls_tls13_context_init failed: %d\n", (int)rc);
        return 1;
    }

    /* Leaf certificate (DER) and its private key. Intermediate certificates,
     * if any, go in noxtls_tls13_set_server_certificate_chain(). */
    ctx.server_cert = cert_der;
    ctx.server_cert_len = cert_len;
    noxtls_tls13_set_server_private_ecdsa(&ctx, key);

    rc = noxtls_tls_set_io_callbacks(&ctx.base.base, send_cb, recv_cb, client);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls13_accept(&ctx);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("TLS 1.3 handshake failed: %d (%s)\n", (int)rc,
               (const char *)noxtls_tls13_last_accept_fail_step());
        (void)noxtls_tls13_context_free(&ctx);
        return 1;
    }
    printf("TLS 1.3 handshake complete, cipher suite 0x%04X\n", (unsigned)ctx.cipher_suite);

    /* Read until the blank line that ends the HTTP request headers. */
    while(used < (uint32_t)(sizeof(request) - 1U)) {
        uint32_t len = (uint32_t)(sizeof(request) - 1U) - used;

        rc = noxtls_tls13_recv(&ctx, &request[used], &len);
        if((rc != NOXTLS_RETURN_SUCCESS) || (ctx.base.base.state != TLS_STATE_CONNECTED)) {
            break;
        }
        used += len;
        request[used] = 0U;
        if(strstr((const char *)request, "\r\n\r\n") != NULL) {
            break;
        }
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (ctx.base.base.state == TLS_STATE_CONNECTED)) {
        rc = noxtls_tls13_send(&ctx, (const uint8_t *)response, (uint32_t)(sizeof(response) - 1U));
    }

    (void)noxtls_tls13_close(&ctx); /* sends close_notify */
    (void)noxtls_tls13_context_free(&ctx);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
}
```

What each part does:

- `noxtls_tls13_context_init()` with `TLS_ROLE_SERVER` prepares one context for one connection. Free it with `noxtls_tls13_context_free()` when the connection ends, also after a failed handshake.
- `server_cert` and `server_cert_len` set the leaf certificate. The context borrows the buffer and does not copy or free it, so one copy serves every connection.
- `noxtls_tls13_set_server_private_ecdsa()` sets the signing key. The context borrows it as well.
- `noxtls_tls13_accept()` runs the whole handshake. `noxtls_tls13_last_accept_fail_step()` names the step that failed.
- `noxtls_tls13_recv()` returns whatever one TLS record contained, which may be less than a full HTTP request. The loop reads until the blank line that ends the headers.
- `noxtls_tls13_close()` sends `close_notify`. A client uses it to tell a complete response from a truncated one.

The rest of `main()` opens a listening socket on `127.0.0.1` and calls `serve_one()` for each accepted connection. The example handles one connection at a time. A server that handles several at once gives each connection its own context and either runs each in its own thread or uses [nonblocking I/O](../guides/nonblocking-io.md). Read [Threading](../guides/threading.md) before you share the library between threads.

## Other key types and certificate chains

| You have | Call |
|----------|------|
| An RSA key | `noxtls_x509_private_key_to_rsa_key()`, then `noxtls_tls13_set_server_private_rsa()` |
| An Ed25519 key | `noxtls_x509_private_key_get_eddsa_seed()`, then `noxtls_tls13_set_server_private_ed25519()` |
| Intermediate CA certificates | `noxtls_tls13_set_server_certificate_chain()` with the intermediates in DER, leaf excluded |
| Several ECDSA certificates on different curves | `noxtls_tls13_add_server_ecdsa_identity()` once per certificate |
| A key in a secure element | `noxtls_tls13_set_crypto_provider_server()` |

To request or require a client certificate, see [Mutual TLS](../guides/mutual-tls.md). To authenticate with a pre-shared key instead of a certificate, see [Pre-shared keys](../guides/psk.md).

## Accept TLS 1.2 clients as well

The unified API accepts TLS 1.3 and TLS 1.2 on the same port. Initialize a `noxtls_tls_connection_t` with `noxtls_tls_connection_init()` and `TLS_ROLE_SERVER`, set the credentials with `noxtls_tls_connection_set_server_cert()` and `noxtls_tls_connection_set_server_private_key_ecdsa()`, and call `noxtls_tls_connection_accept()`. Send, receive and close work as in the unified client. The [unified API reference](../api/tls_unified.md) lists the functions.

## The full sample server

`https_server` in `applications/https_server/` is a larger program built on the same calls. It adds PEM or DER selection, RSA and EdDSA keys, a TLS 1.2 fallback certificate, ALPN, cipher suite selection, client certificates, external PSK and debug logging. Run it like this:

```bash
./binary/https_server 8443 --cert server.crt --key server.key
```

See the [HTTPS server sample](../applications/app_https_server.md) for its options.

## Build it in your own project

The CMake setup is the same as for the client: add NoxTLS with `add_subdirectory` and link `noxtls_tls`. See [Build it in your own project](./tls-client.md#build-it-in-your-own-project).

For a server image that keeps RSA, ECDSA and certificate support and drops unrelated algorithms, configure with `-D NOXTLS_PROFILE=tls_server_pki`. The [Configuration reference](../configuration-guide.md) lists what the profile contains.

## Next step

Secure a UDP protocol in [Your first DTLS endpoint](./dtls-embedded.md).

---
sidebar_position: 8
title: HTTPS client
description: "NoxTLS https_client sample: fetch a URL over TLS 1.2 or TLS 1.3, with every argument, the trust anchor rules, the localhost fallback and exit codes."
---

# HTTPS client

`https_client` connects to an HTTPS server, verifies its certificate against one trust anchor that you supply, sends an HTTP `GET` and prints the response.

Source: [`applications/https_client/main.c`](https://github.com/argenox/noxtls/blob/master/applications/https_client/main.c). It is a single file of about 740 lines and a good template for a TLS client over BSD sockets or Winsock.

## Build

The program builds with the library when `BUILD_APPLICATIONS` is `ON` (the default) and TLS 1.2 is enabled.

```bash
cmake -S . -B build -DBUILD_TESTS=OFF
cmake --build build --target https_client
```

The executable is `binary/https_client` in the repository root.

## Usage

```text
https_client <https://host[:port]/path> [port] [tls12|tls13|auto] [--ca <file>] [keylog=<path>|--keylog <path>] [tlsdump=<path>|--tlsdump <path>]
```

The first three arguments are positional. The options follow them.

| Argument | Required | Description |
| --- | --- | --- |
| URL | yes | `https://host[:port]/path`. The host is also sent as the SNI name. |
| `port` | no | A number in second position overrides the port in the URL. The default is 443. |
| `tls12`, `tls13` or `auto` | see below | Protocol version. `tls12` is the default. `auto` tries a TLS 1.3 handshake and then a TLS 1.2 handshake if the first one fails. |
| `--ca <file>` | yes, except for localhost | Trust anchor: one certificate in PEM or DER. The server chain must lead to it. |
| `keylog=<path>` or `--keylog <path>` | no | Write TLS 1.3 secrets in NSS key log format, for Wireshark. |
| `tlsdump=<path>` or `--tlsdump <path>` | no | Append a hex dump of every TLS record to a file. |

### Argument order

The second argument must be a port number or a version word. The third argument, when the second is a port, must be a version word. An option in either of those positions is rejected with `ERROR: Invalid TLS mode (use tls12|tls13|auto)`.

In practice, always give the version before `--ca`:

```bash
# Works
https_client https://example.com/ tls13 --ca root.pem
https_client https://example.com/ 443 tls13 --ca root.pem

# Rejected: --ca is in the position of the version word
https_client https://example.com/ --ca root.pem
https_client https://example.com/ 443 --ca root.pem
```

### Trust anchor

The client has no built-in trust store and does not read the system store. Without a trust anchor it stops before it connects:

```text
ERROR: No trust anchor configured. Use --ca <ca_cert.pem|der>.
```

`--ca` loads one certificate. For a public site, pass the root CA certificate that the site's chain ends in.

### Localhost fallback

When the host is exactly `localhost` or `127.0.0.1` and you give no `--ca`, the client loads `server.crt` from the current working directory as the trust anchor. This lets `https_client https://localhost:8443/ 8443 tls13` work when you run it in the directory that holds the certificate of a local [HTTPS server](./app_https_server.md). If the file is missing, the client prints `ERROR: Failed to load trust anchor from 'server.crt'` and exits with status 1.

## Examples

Fetch a page from a local `https_server`, with an explicit trust anchor:

```bash
https_client https://localhost:8443/ 8443 tls13 --ca server.crt
```

The same, using the localhost fallback (run it where `server.crt` is):

```bash
https_client https://localhost:8443/ 8443 tls13
```

Fetch a page from a public site. First save the root CA certificate of that site as a PEM file. A browser can export it from the certificate viewer, and the CA publishes it on its website.

```bash
https_client https://example.com/ 443 tls13 --ca ./root_ca.pem
```

Let the client choose the version:

```bash
https_client https://example.com/ auto --ca ./root_ca.pem
```

Capture secrets and records for analysis:

```bash
https_client https://example.com/ 443 tls13 --ca ./root_ca.pem --keylog keys.log --tlsdump records.txt
```

## Output

```text
Connecting to localhost:8443/
Starting TLS handshake (mode=tls13)...
Attempting TLS 1.3...
TLS handshake complete
---- Response ----
HTTP/1.1 200 OK
...
TLS connection closed by peer (close_notify).

---- End Response ----
```

## Exit status

| Status | Meaning |
| --- | --- |
| 0 | The handshake succeeded and the server ended the response with an authenticated `close_notify`. |
| 1 | Anything else: bad arguments, no trust anchor, the trust anchor failed to load, the TCP connection failed, the handshake failed, or the response was cut short. |

The client treats a transport end-of-file, a record that fails authentication or a fatal alert before `close_notify` as an error, because the response printed so far may be truncated or forged. It prints `ERROR: response not completed by close_notify` in that case.

When the handshake fails, the client prints the numeric NoxTLS return code. Look it up in [Return codes](../api/return_codes.md). For more detail on a certificate failure, run [tlscurl](./app_tlscurl.md) against the same server.

## What the code shows

| Step | Function in `main.c` | NoxTLS calls |
| --- | --- | --- |
| Load a trust anchor into the global trust store | `https_configure_trust_store` | `noxtls_x509_certificate_load_file`, `noxtls_x509_certificate_chain_init`, `noxtls_x509_certificate_chain_add`, `noxtls_x509_trust_store_set` |
| Create a context and set the server name | `main` | `noxtls_tls13_context_init`, the `server_name` and `server_name_len` fields |
| Attach socket I/O | `https_send_cb`, `https_recv_cb` | `noxtls_tls_set_io_callbacks` |
| Handshake | `main` | `noxtls_tls13_connect`, `noxtls_tls12_connect` |
| Exchange data | `main` | `noxtls_tls13_send`, `noxtls_tls13_recv` |
| Shut down | `main` | `noxtls_tls13_close`, `noxtls_tls13_context_free`, `noxtls_x509_trust_store_clear` |

The context borrows the host name buffer: it stores the pointer, not a copy. Keep the buffer alive until you free the context.

For a shorter client written as a tutorial, see [Your first TLS client](../start-here/tls-client.md). For trust stores, per-connection policies and revocation, see [Certificate verification](../guides/certificate-verification.md).

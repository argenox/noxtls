---
sidebar_position: 9
title: HTTPS server
description: "NoxTLS https_server sample: serve a status page over TLS 1.2 and TLS 1.3, with every command-line option, a working test certificate recipe and mutual TLS."
---

# HTTPS server

`https_server` listens on a TCP port, completes a TLS 1.3 or TLS 1.2 handshake with each client and returns an HTML page that shows the negotiated version, cipher suite, key exchange and handshake hash. It is also the server that the interoperability tests run against, so it has options for cipher suites, ALPN, external PSK and client certificates.

Source: [`applications/https_server/main.c`](https://github.com/argenox/noxtls/blob/master/applications/https_server/main.c).

## Build

The program builds with the library when `BUILD_APPLICATIONS` is `ON` (the default) and TLS 1.2 is enabled.

```bash
cmake -S . -B build -DBUILD_TESTS=OFF
cmake --build build --target https_server
```

The executable is `binary/https_server` in the repository root.

## Create a test certificate

The server needs a certificate and its private key. NoxTLS clients reject a server certificate that is marked as a CA, and `openssl req -x509` marks its output as a CA unless you tell it otherwise. Use a small configuration file so that the certificate is an end-entity certificate:

```ini
# leaf.cnf
[req]
distinguished_name = dn
x509_extensions = leaf
prompt = no

[dn]
CN = localhost

[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
```

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -config leaf.cnf -keyout server.key -out server.crt
```

A client that uses `server.crt` as its trust anchor accepts this certificate, because a presented certificate that is identical to a trust anchor is accepted. With a certificate from plain `openssl req -x509` the client handshake fails with `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED` (21).

This is a test certificate. In production, use a certificate issued by your CA.

## Usage

```text
https_server [port] [options]
```

Arguments can be in any order. An argument that does not start with `-` is the port.

Start the server and test it with the [HTTPS client](./app_https_client.md):

```bash
https_server 8443 --cert server.crt --key server.key
```

```bash
https_client https://localhost:8443/ 8443 tls13 --ca server.crt
```

The server prints its address, certificate and key, then handles connections until you stop it with Ctrl+C.

## Options

### Network

| Option | Default | Description |
| --- | --- | --- |
| `port` | `8443` | Listen port. |
| `-if <ip>`, `--interface <ip>` | `127.0.0.1` | IPv4 address to bind. Use `0.0.0.0` to accept connections from other hosts. |

### Certificate and key

| Option | Default | Description |
| --- | --- | --- |
| `--cert <file>` | `server.crt` | Server certificate. |
| `--cert-format <fmt>` | `auto` | `auto`, `pem` or `der`. |
| `--cert-chain <files>` | none | Intermediate certificates, as a comma-separated list of files. They use the format given by `--cert-format`. |
| `--key <file>` | `server.key` | Server private key. |
| `--key-format <fmt>` | `auto` | `auto`, `pem` or `der`. |

Supported key types: RSA for TLS 1.2 and TLS 1.3, and ECDSA, Ed25519 and Ed448 for TLS 1.3.

### TLS 1.2 fallback credentials

When the primary key is not RSA, TLS 1.2 clients need a second, RSA identity.

| Option | Default | Description |
| --- | --- | --- |
| `--tls12-cert <file>` | none | RSA certificate for TLS 1.2. |
| `--tls12-cert-format <fmt>` | `auto` | `auto`, `pem` or `der`. |
| `--tls12-cert-chain <files>` | none | Intermediate certificates for the TLS 1.2 identity, comma-separated. |
| `--tls12-key <file>` | none | RSA private key for TLS 1.2. |
| `--tls12-key-format <fmt>` | `auto` | `auto`, `pem` or `der`. |

On Unix, if you omit these options the server looks for `tls12_rsa.crt` and `tls12_rsa.key` in the directory of the primary certificate. On Linux it also looks next to the `https_server` executable.

### Protocol

| Option | Default | Description |
| --- | --- | --- |
| `--cipher-suites <list>` | library default | Allowlist of cipher suites, comma-separated, by name or hex id. Example: `TLS_AES_128_GCM_SHA256,0x1303`. At most 64 entries. |
| `--alpn <protocols>` | `http/1.1` | ALPN protocols, comma-separated. At most 8 names, each shorter than 64 characters. |
| `--disable-tls13` | off | Negotiate TLS 1.2 only. |
| `--unified` | off | Use the unified `noxtls_tls_connection_t` API instead of the version-specific contexts. Cannot be combined with the client certificate options. |
| `--enable-heartbeat` | off | Enable the TLS 1.2 heartbeat extension (RFC 6520). |
| `--disable-heartbeat` | on | Disable the TLS 1.2 heartbeat extension. This is the default. |

### TLS 1.3 external PSK

| Option | Default | Description |
| --- | --- | --- |
| `--tls13-psk-id <text>` | none | PSK identity, 1 to 256 bytes. |
| `--tls13-psk-key <hex>` | none | PSK key in hex without `0x`, at most 64 bytes. |
| `--tls13-psk-mode <mode>` | `psk_dhe_ke` | `psk_ke` or `psk_dhe_ke`. |

Give `--tls13-psk-id` and `--tls13-psk-key` together. The server stops with an error if only one is present. See [Pre-shared keys](../guides/psk.md).

### Client certificates (mutual TLS)

| Option | Description |
| --- | --- |
| `--request-client-cert` | Ask the client for a certificate. A client without one can still connect. |
| `--require-client-cert` | Require a client certificate. In TLS 1.3 a client without one gets a `certificate_required` alert. In TLS 1.2 the handshake fails. |
| `--client-ca <file>` | CA certificate (PEM or DER) that client certificates must chain to. Without it the server cannot verify a client certificate and refuses every one. |

Example:

```bash
https_server 8443 --cert server.crt --key server.key --require-client-cert --client-ca client_ca.pem
```

See [Mutual TLS](../guides/mutual-tls.md).

### Diagnostics

| Option | Description |
| --- | --- |
| `-v` | Standard debug output. |
| `-vv` | Full debug output, including verbose TLS 1.3 traces. |
| `--debug-log <file>` | Append the NoxTLS debug output to a file. |
| `--version`, `-V` | Print the NoxTLS build version and exit. |
| `--help`, `-h` | Print the option list and exit. |

### Interoperability testing

These options exist for the tlsfuzzer test runs. You do not need them for normal use.

| Option | Description |
| --- | --- |
| `--interop-mode` | Echo application data, defer `close_notify` and do not force an HTTP response. |
| `--expect-client-sni <host>` | Send an `unrecognized_name` warning alert when the ClientHello SNI is not `host`. |
| `--expect-client-sni-fatal` | With `--expect-client-sni`, send a fatal `unrecognized_name` alert on mismatch. |
| `--tls13-ecdsa-matrix-dir <dir>` | Directory with one `.crt` and `.key` pair per curve (`prime256v1`, `secp384r1`, `secp521r1`, `brainpoolP256r1`, `brainpoolP384r1`, `brainpoolP512r1`). Requires an ECDSA primary key. |

## Exit status

`--help` and `--version` exit with status 0. An unknown option, an invalid value, a certificate or key that fails to load, or a listen socket that cannot be created prints an error and exits with a non-zero status.

## Common errors

| Message or symptom | Cause | Fix |
| --- | --- | --- |
| `ERROR: Failed to load certificate 'server.crt' as auto` | The file is missing or is not a valid PEM or DER certificate. | Check the path. Run the server in the directory that holds the files, or pass `--cert` and `--key`. |
| `ERROR: Failed to create listen socket` | The port is in use, or the address is not on this host. | Pick another port or address. |
| The client reports return code 21 | The server certificate is marked as a CA, or it does not chain to the client trust anchor. | Create the certificate as shown above and pass it to the client with `--ca`. |
| A TLS 1.2 client cannot connect to a server with an ECDSA key | No RSA identity for TLS 1.2. | Add `--tls12-cert` and `--tls12-key`. |

## What the code shows

| Step | NoxTLS calls |
| --- | --- |
| Load the certificate and key | `noxtls_x509_certificate_load_file`, `noxtls_x509_private_key_load_file`, `noxtls_x509_private_key_to_rsa_key`, `noxtls_x509_private_key_to_ecc_key` |
| Request client authentication | `noxtls_tls13_request_client_auth`, `noxtls_tls13_require_client_auth` |
| External PSK | `tls13_set_external_psk` |
| Unified API path | `noxtls_tls_connection_init`, `noxtls_tls_connection_set_server_cert`, `noxtls_tls_connection_set_server_private_key`, `noxtls_tls_connection_accept`, `noxtls_tls_connection_send`, `noxtls_tls_connection_recv` |
| Debug output | `noxtls_debug_set_level`, `noxtls_debug_set_log_file` |

The file is about 3,900 lines because it covers every key type and test mode. For a server you can read in one sitting, see [Your first TLS server](../start-here/https-server.md).

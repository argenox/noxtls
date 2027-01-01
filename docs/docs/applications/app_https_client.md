---
sidebar_position: 8
title: HTTPS client
description: "NoxTLS HTTPS / TLS client sample application with multi-cert CA bundles, mTLS, SNI, ALPN, PQC groups, and certificate inspection."
---

# HTTPS client

HTTPS and TLS 1.3/1.2 client using the NoxTLS TLS library (`https_client`).

Defaults to `auto` mode (attempts TLS 1.3 first and falls back to TLS 1.2 if needed). Supports multi-certificate PEM CA bundles (`--ca`), mutual TLS client certificates (`--cert`/`--key`), SNI override (`--sni` / `-servername`), multi-protocol ALPN (`--alpn`), peer certificate chain display (`--showcerts`), ChaCha20 preference (`--prefer-chacha`), supported/PQC hybrid groups (`--groups`), IPv6 bracket URLs, and NSS key logging (`--keylog`).

`https_client` does not automatically load the operating system trust store - pass a PEM CA bundle or single DER/PEM trust anchor with `--ca <ca.pem|der>`. For `localhost` / `127.0.0.1`, if `--ca` is omitted, it defaults to `server.crt` in the current working directory.

## Building

Built as part of the main project when `BUILD_APPLICATIONS=ON`. Output binary: `./build/binary/https_client` (Make/Ninja) or `.\build\binary\Release\https_client.exe` (Windows Visual Studio).

## Usage

Run `./build/binary/https_client --help` to display all command-line options.

## Examples

```bash
# Connect to local HTTPS server (defaults to auto / TLS 1.3) and display server certificate
./build/binary/https_client https://127.0.0.1:8443 --ca server.crt --showcerts

# Connect using a multi-certificate CA bundle with SNI override and ALPN
./build/binary/https_client https://example.com/ 443 tls13 --ca cacert.pem --sni example.com --alpn h2,http/1.1

# Mutual TLS (mTLS) client authentication with PQC hybrid group
./build/binary/https_client https://127.0.0.1:8443 --ca ca-bundle.pem \
  --cert client.crt --key client.key --groups x25519_mlkem768
```

## Exit status

The client exits with status 1 when the response is not ended by an authenticated `close_notify` (transport EOF, a record that fails authentication, or a fatal alert), because the printed response may then be truncated or forged.

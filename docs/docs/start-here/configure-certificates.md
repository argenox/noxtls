---
sidebar_position: 6
title: Certificates and trust
description: Create, inspect and convert X.509 certificates for NoxTLS, load them in C, and understand what a NoxTLS client checks during the handshake.
keywords:
  - x509
  - certificates
  - trust store
  - pki
  - tutorial
---

# Certificates and trust

A TLS or DTLS server proves its identity with an X.509 certificate and a private key. A client decides whether to accept it by checking the certificate against a trust store. This page shows how to prepare that material, how to load it, and what NoxTLS checks.

## What a NoxTLS client checks

During the handshake a client verifies the server certificate in this order:

1. The chain. The certificate must chain to an anchor in the trust store. Intermediate certificates sent by the server are used to build the path. An empty trust store fails.
2. Validity dates of every certificate in the path, when the build has a clock (`NOXTLS_HAVE_TIME=1`, the default).
3. Leaf rules. The server certificate must not be a CA certificate. If it has a key usage or extended key usage extension, the extension must allow TLS server authentication.
4. The handshake signature, which proves that the server holds the private key.
5. The host name. The name in `server_name` must match a DNS subject alternative name, or the common name when the certificate has no DNS alternative names. An IP address literal is matched against IP address alternative names only. This check runs only when you set `server_name`.

A failure in steps 1 to 3 returns `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED` or a more specific `NOXTLS_RETURN_CERT_` code. [Certificate verification](../guides/certificate-verification.md) describes CRLs, per-connection policies and how to read the failure details.

## Create a test certificate

For a server on your own machine:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout server.key -out server.crt -days 365 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:FALSE"
```

This creates a P-256 key and a self-signed certificate. The client trusts it by loading `server.crt` itself as the anchor. `CA:FALSE` is required because of the leaf rule above: without it OpenSSL marks the certificate as a CA and NoxTLS clients reject it with return code 21.

For RSA, replace the first line with `openssl req -x509 -newkey rsa:2048 \` and keep the rest.

In production, a certificate authority issues the server certificate and the device stores only the root, or the intermediate that it must trust.

## Inspect and convert

The `noxtls-cert` tool is built with the samples into `binary/`.

```bash
./binary/noxtls-cert info -i server.crt        # subject, issuer, dates, key type
./binary/noxtls-cert verify -i server.crt      # parse and check the validity dates
./binary/noxtls-cert keyinfo -i server.key     # private key type and format
./binary/noxtls-cert keymatch -i server.crt -k server.key
```

Firmware usually stores DER, and tools usually exchange PEM. Convert between them:

```bash
./binary/noxtls-cert convert -i server.crt -o server.der -f der
./binary/noxtls-cert convert -i server.der -o server.pem -f pem
./binary/noxtls-cert keywrite -i key.der -o key.pem -f pem
```

`-I` sets the input format explicitly (`der`, `pem` or `auto`), and `-O` is the long form of `-f`. The same commands are available as `noxtls cert` in the combined `noxtls` tool. See the [cert tool](../applications/app_cert.md) and [certgen](../applications/app_certgen.md) pages for all commands.

Handle private key files with care. Keep them out of the repository and restrict their permissions.

## Load certificates in C

| Task | Function |
|------|----------|
| Parse a certificate from a PEM or DER file | `noxtls_x509_certificate_load_file()` |
| Parse a certificate from memory | `noxtls_x509_certificate_parse_der()`, `noxtls_x509_certificate_parse_pem()` |
| Parse DER in place without a heap copy | `noxtls_x509_certificate_parse_der_nocopy()` |
| Build a list of anchors | `noxtls_x509_certificate_chain_init()`, `noxtls_x509_certificate_chain_add()` |
| Install the global trust store (copies the anchors) | `noxtls_x509_trust_store_set()` |
| Install the trust store from DER arrays without copying | `noxtls_x509_trust_store_set_der_nocopy()` |
| Remove the trust store | `noxtls_x509_trust_store_clear()` |
| Parse a private key | `noxtls_x509_private_key_load_file()`, `noxtls_x509_private_key_parse_der()`, `noxtls_x509_private_key_parse_pem()` |
| Convert a parsed key for TLS | `noxtls_x509_private_key_to_ecc_key()`, `noxtls_x509_private_key_to_rsa_key()` |

Complete code:

- Client trust store: [Your first TLS client, step 2](./tls-client.md#step-2-the-trust-store).
- Server certificate and key: [Your first TLS server, step 1](./https-server.md#step-1-load-the-certificate-and-the-key).

The [Certificates API](../api/certs.md) documents every function.

## Store certificates on a device

| Item | Typical storage | Notes |
|------|-----------------|-------|
| Trust anchors | DER arrays in flash | Store only the roots or intermediates the device must trust. Install them with `noxtls_x509_trust_store_set_der_nocopy()` to avoid RAM copies. |
| Device certificate | DER in flash | Sent to the peer as is. |
| Private key | DER in protected flash, or a secure element | A key in a secure element never leaves it. See [ATECC608 secure element](../atecc608-secure-element.md). |

To turn a DER file into a C array, use a tool such as `xxd -i server.der`.

## Time

Certificate validity checks need the current time. On a host the library uses `time()`. On a device, set the clock from an RTC or from the network before the first handshake. A build with `NOXTLS_HAVE_TIME=0` skips the validity date checks, which means that expired certificates are accepted. Use that setting only on devices that have no time source at all, and say so in your security documentation.

## Post-quantum certificates

With `NOXTLS_CFG_FEATURE_ML_DSA=ON` the library parses ML-DSA keys and certificates and can use them in TLS 1.3. See [TLS 1.3 post-quantum](../api/tls13_pqc.md) and the [ML-DSA API](../api/mldsa.md).

## Next step

Bring the library up on your hardware in [Port to your platform](./port-to-platform.md).

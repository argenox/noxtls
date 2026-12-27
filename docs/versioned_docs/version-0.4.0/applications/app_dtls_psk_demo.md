---
title: DTLS PSK demo
description: "In-process DTLS 1.2 and DTLS 1.3 handshake walkthrough that prints each message; it does not perform a PSK handshake."
---

# DTLS PSK demo

`dtls_psk_demo` runs a DTLS client and server in one process and prints each handshake step. Use it to see the DTLS message flow, fragmentation and reassembly. It is not a PSK example, despite its name:

- The DTLS 1.2 path runs a full ECDHE handshake with a server certificate when the build includes the certificate data, and a simplified exchange otherwise. NoxTLS has no TLS 1.2 or DTLS 1.2 PSK cipher suites.
- The DTLS 1.3 path is a simplified walkthrough that sends a ClientHello and describes the remaining flight. It does not call `tls13_set_external_psk`.

For a working DTLS 1.3 PSK client and server over UDP, use [Your first DTLS endpoint](../start-here/dtls-embedded.md) and its source in `applications/examples/dtls_psk_min`. PSK configuration is covered in [Pre-shared keys](../guides/psk.md).

## Building

The demo is built with the other samples when `BUILD_APPLICATIONS` is ON. The target name is `dtls_psk_demo` and the executable goes to `binary/`.

## Usage

```sh
dtls_psk_demo [--chacha|--aes] [1.2|1.3]
```

| Argument | Effect |
| --- | --- |
| none | Run the DTLS 1.2 demo, then the DTLS 1.3 demo. |
| `1.2` or `12` | Run only the DTLS 1.2 demo. |
| `1.3` or `13` | Run only the DTLS 1.3 demo. |
| `--chacha` | Prefer ChaCha20-Poly1305 in the DTLS 1.3 demo. |
| `--aes` | Prefer AES-GCM in the DTLS 1.3 demo (default). |

Any other argument prints the usage line and exits.

## Examples

```sh
./binary/dtls_psk_demo
./binary/dtls_psk_demo 1.3
./binary/dtls_psk_demo --chacha 1.3
```

In your own code, select the TLS 1.3 or DTLS 1.3 cipher preference with `noxtls_tls13_set_prefer_chacha20(ctx, 1)` for ChaCha20-Poly1305 or `noxtls_tls13_set_prefer_chacha20(ctx, 0)` for AES-GCM before the handshake. DTLS timeouts, MTU, ACK ranges and anti-amplification limits are set through the functions in `noxtls-lib/tls/noxtls_dtls_common.h`; see the [DTLS API](../api/dtls.md).

---
sidebar_position: 1
title: What is NoxTLS
description: What NoxTLS provides, which protocols and algorithms it implements, how the repository is laid out, and where to start.
keywords:
  - noxtls
  - embedded tls
  - dtls
  - c cryptography
  - overview
---

# What is NoxTLS

NoxTLS is a C99 library that implements TLS, DTLS, X.509 and the cryptography under them. It targets microcontrollers and embedded Linux, and it also builds on Linux, macOS and Windows so you can develop and test on a host.

The library does not open sockets. You give each connection a send callback and a receive callback, and NoxTLS calls them to move records. The same application code runs over BSD sockets, lwIP, Zephyr sockets or a custom driver.

## What you get

| Area | Contents |
|------|----------|
| TLS | TLS 1.3 and TLS 1.2 client and server. Session resumption, 0-RTT (opt-in), external PSK, mutual TLS, ALPN, SNI, record size limit. TLS 1.0 and 1.1 are available but off by default. |
| DTLS | DTLS 1.3 (RFC 9147) and DTLS 1.2 (RFC 6347). Cookies, retransmission, replay protection, Connection ID. See the [DTLS 1.3 guide](../dtls13.md). |
| Certificates | X.509 parsing and chain verification, hostname checks, CRLs, a global trust store and per-connection verify policies. |
| Symmetric ciphers | AES (ECB, CBC, CTR, CFB, OFB, XTS, GCM, CCM, CMAC, key wrap), ChaCha20-Poly1305, ARIA, Camellia. DES and RC4 exist for legacy interoperability. |
| Hashes and MAC | SHA-2, SHA-3 and SHAKE, BLAKE2, HMAC. SHA-1, MD5, MD4 and RIPEMD-160 exist for legacy formats. |
| Public key | RSA, ECDSA, ECDH, DH, DSA, X25519, X448, Ed25519, Ed448. |
| Post-quantum | ML-KEM, HQC, ML-DSA, SLH-DSA, Falcon, LMS/HSS, XMSS. All are off by default. See [Post-quantum cryptography](../quantum-crypto.md). |
| Key derivation and RNG | HKDF, PBKDF2, a deterministic random bit generator with a pluggable entropy source. |
| PAKE | SPAKE2+ (RFC 9383) with Matter PASE helpers, and EC-JPAKE (RFC 8236) with the DTLS 1.2 suite used by Thread. See [SPAKE2+](../spake2p.md) and [EC-JPAKE](../ecjpake.md). |
| Profiles | Build presets such as `minimal_tls_client`, `tls_server_pki`, `crypto_only`, `fips_like_profile` and `cnsa2_tls13`. See the [Configuration reference](../configuration-guide.md). |
| Coding standard | Written against MISRA C:2025 since 0.3.0. See [MISRA C:2025](../misra-c.md). |

Every algorithm and protocol version is a build option, so a product links only what it uses.

## Supported elliptic curves

| Curve | Use |
|-------|-----|
| NIST P-256 (secp256r1) | ECDSA, ECDH, TLS key exchange |
| NIST P-384 (secp384r1) | ECDSA, ECDH, TLS key exchange |
| NIST P-521 (secp521r1) | ECDSA, ECDH |
| X25519 | Key agreement, TLS 1.3 key share |
| X448 | Key agreement |
| Ed25519 (RFC 8032) | Signatures, X.509 keys |
| Ed448 (RFC 8032) | Signatures, X.509 keys. Off by default (`NOXTLS_CFG_FEATURE_ED448`). |

## How a connection works

1. Initialize a context: `noxtls_tls13_context_init()` for TLS 1.3, `noxtls_dtls13_context_init()` for DTLS 1.3, or `noxtls_tls_connection_init()` for the unified API that negotiates TLS 1.3 or 1.2.
2. Register your transport with `noxtls_tls_set_io_callbacks()`.
3. Configure identity and trust: a trust store on clients, a certificate and private key on servers, or a pre-shared key on both.
4. Run the handshake with `noxtls_tls13_connect()` or `noxtls_tls13_accept()`.
5. Exchange data with `noxtls_tls13_send()` and `noxtls_tls13_recv()`, then close and free the context.

The tutorials in this section show each step as a complete program that is compiled in CI.

## Repository layout

```text
noxtls/
  noxtls-lib/     Library sources: common, mdigest, mac, kdf, encryption, pkc, drbg, certs, pake, tls, vendor
  applications/   Command line tools and samples, plus the tutorial programs in applications/examples/
  ports/          Zephyr module and ESP-IDF component
  utility/        Helpers shared by the tools
  ut/             Unit and regression tests
  docs/           This documentation site
  noxtls_config.h Default configuration
```

Hardware acceleration backends for STM32, EFR32, nRF, CC13xx and ATECC608 are in `noxtls-lib/vendor/`. The [Architecture](../architecture.md) page describes the modules and their dependencies.

## Two ways to build

- Host. Build the library, the tools and the tests with CMake on Linux, macOS or Windows. Use this for development, interoperability tests and CI. Start with the [Quickstart](./quickstart.md).
- Embedded. Add NoxTLS to your firmware build with CMake `add_subdirectory`, as a Zephyr west module, or as an ESP-IDF component. Then connect entropy, time and transport to your platform. See [Port to your platform](./port-to-platform.md).

## Who uses it

- Firmware teams that need HTTPS, MQTT over TLS or a custom TLS protocol on a constrained device.
- Products that secure UDP with DTLS, for example CoAP or Thread commissioning.
- Projects that must show MISRA C evidence for their TLS and cryptography code.
- Teams that plan a migration to post-quantum algorithms or a CNSA 2.0 profile. See [CNSA 2.0 readiness](../cnsa2-readiness.md).

## Where to go next

Build the library and run the samples in the [Quickstart](./quickstart.md). If the library already builds, go to [Your first TLS client](./tls-client.md).

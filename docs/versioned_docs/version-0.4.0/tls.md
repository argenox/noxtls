---
sidebar_position: 7
title: "TLS and DTLS protocol overview"
description: Which TLS and DTLS versions, features and extensions NoxTLS implements, with links to the task guides and the API reference.
keywords:
  - noxtls
  - tls 1.3
  - dtls
  - embedded tls
  - cipher suites
  - handshake
---

# TLS and DTLS protocol overview

NoxTLS implements Transport Layer Security (TLS) and Datagram TLS (DTLS) for client and server connections over callback-based I/O: sockets, custom transports or test harnesses. This page lists what is implemented. For how to use it, start with the task guides listed at the end.

The default build enables TLS 1.2 and 1.3 and DTLS 1.2 and 1.3. TLS 1.0 and 1.1 are available when enabled in `noxtls_config.h` (`NOXTLS_FEATURE_TLS10`, `NOXTLS_FEATURE_TLS11`).

## Protocol overview

| Protocol | Wire versions | Default build | Primary APIs |
|----------|---------------|---------------|--------------|
| TLS 1.2 | `0x0303` | On | [tls12](./api/tls12), [unified](./api/tls_unified) |
| TLS 1.3 | `0x0304` | On | [tls13](./api/tls13), [unified](./api/tls_unified) |
| TLS 1.0 / 1.1 | `0x0301` / `0x0302` | Off | [tls10](./api/tls10), [tls11](./api/tls11) |
| DTLS 1.2 | `0xFEFD` | On | [dtls12](./api/dtls12) via `noxtls_dtls12_context_init` |
| DTLS 1.3 | `0xFEFC` | On | [dtls13](./api/dtls13) via `noxtls_dtls13_context_init` |

## TLS 1.3 features

| Area | Support |
|------|---------|
| Full handshake (1-RTT) | Client and server |
| HelloRetryRequest | Supported |
| KeyUpdate | Send and receive |
| Session resumption | NewSessionTicket with single-use tickets, PSK binder |
| External PSK | [tls13_set_external_psk](./api/tls13.md#tls13_set_external_psk), see [Pre-shared keys](./guides/psk.md) |
| 0-RTT early data | Client and server. The server accepts it only after an explicit opt-in. See [Session resumption and 0-RTT](./guides/session-resumption.md). |
| PSK modes | `psk_ke`, `psk_dhe_ke` (ECDHE-PSK) |
| Client authentication (mTLS) | RSA, ECDSA, Ed25519, Ed448, and feature-gated ML-DSA, SLH-DSA and Falcon. See [Mutual TLS](./guides/mutual-tls.md). |
| ALPN | Offer, select, and verify |
| SNI | Client send and server validation |
| Record Size Limit (RFC 8449) | Negotiation and send chunking |
| Channel bindings (RFC 5929) | `tls-unique` style export API |
| Signature algorithms | RSA-PSS, ECDSA (P-256/P-384/P-521), Ed25519 |
| Named groups | X25519, X448, FFDHE (RFC 7919), optional ML-KEM / hybrids |

## TLS 1.2 features

| Area | Support |
|------|---------|
| Cipher suites | Default: forward-secret AEAD only (ECDHE-ECDSA, ECDHE-RSA, DHE-RSA with AES-GCM, ChaCha20-Poly1305, AES-CCM). Opt-in (`NOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES`): AES-CBC, ARIA-CBC, 3DES and RSA key transport ([details](./configuration-guide#tls-12-secure-defaults-and-legacy-compatibility)) |
| Signature schemes | SHA-256 or stronger RSA PKCS#1, RSA-PSS and ECDSA; SHA-1 only with `NOXTLS_CFG_TLS12_ENABLE_SHA1_SIGNATURES` (a client without signature_algorithms is refused by default) |
| Secure renegotiation (RFC 5746) | `renegotiation_info` and fallback SCSV handling |
| Encrypt-then-MAC (RFC 7366) | Negotiated and applied on record layer |
| Extended Master Secret (RFC 7627) | Offer, negotiation, session/ticket binding |
| Session tickets (RFC 5077) | ServerHello echo, NewSessionTicket, cache hooks |
| Maximum fragment length (RFC 6066) | `noxtls_tls12_set_max_fragment_length` |
| SNI, ALPN | Same extension framework as TLS 1.3 stack |
| Raw public keys (RFC 7250) | Certificate type negotiation |
| OCSP stapling (RFC 6066) | Client `status_request` with verification of the stapled response, server CertificateStatus |
| Pre-shared keys | Not available. TLS 1.2 has no PSK cipher suites. DTLS 1.2 offers [EC-JPAKE](./ecjpake.md). |
| Heartbeat (RFC 6520) | Extension and record handling (conformance still improving) |

## DTLS 1.2 features (RFC 6347)

| Area | Support |
|------|---------|
| Record layer | 13-byte header, epoch and 48-bit sequence |
| Handshake | Fragmentation and reassembly |
| Loss recovery | Retransmission timer, flight buffers |
| DoS mitigation | HelloVerifyRequest cookie (generate/verify) |
| Replay protection | Sliding window per epoch |
| Configuration | [noxtls_dtls_set_mtu](./api/dtls#noxtls_dtls_set_mtu), [dtls_set_retransmit](./api/dtls#dtls_set_retransmit), anti-amplification limit |

Initialize with [noxtls_dtls12_context_init](./api/dtls12#noxtls_dtls12_context_init), then use the same [noxtls_tls12_connect](./api/tls12#noxtls_tls12_connect) / [noxtls_tls12_accept](./api/tls12#noxtls_tls12_accept) and send/recv APIs as for TLS over TCP.

:::caution Interoperability note
In 0.3.0, DTLS 1.2 was brought in line with RFC 6347 and interoperates with OpenSSL (tested with OpenSSL 3.6.2, NoxTLS as client and as server). Earlier builds hashed TLS-style handshake headers, sent Finished without a DTLS handshake header, and left the epoch out of the MAC and AEAD sequence number, so they only worked with another NoxTLS peer. They cannot complete a DTLS 1.2 handshake with 0.3.0: upgrade both ends together. See the [Release Notes](./release-notes.md) for the remaining DTLS 1.2 limitations.
:::

## DTLS 1.3 features (RFC 9147)

DTLS 1.3 shares the TLS 1.3 handshake and cipher suites but uses a datagram record layer. NoxTLS implements the following (see also the [DTLS 1.3 guide](./dtls13)):

| Area | Support |
|------|---------|
| Key schedule | HKDF labels use the `dtls13` prefix (not `tls13`) |
| ClientHello | Empty `legacy_session_id`, zero-length `legacy_cookie` in first flight |
| Unified record header | Connection ID bit, sequence number length bit, optional length field |
| Record number protection | Truncated on wire, reconstructed before AEAD |
| Replay detection | Per low epoch; benign epoch mismatch discarded |
| Handshake reassembly | Overlap checks, bounded future-message queue |
| ACK records | Parse ACK ranges; retransmit skips acknowledged records |
| Retransmission | RTT-based timer when ACKs available; final-flight ACK retention (2 MSL window) |
| Connection ID | RequestConnectionId / NewConnectionId APIs, spare CID pool, rotation hooks |
| KeyUpdate | Independent read/write epoch tracking across epoch wrap |
| Short tags | CCM_8 suites padded before AEAD when tag length &lt; 16 bytes |
| MTU-aware fragmentation | Handshake fragment size accounts for unified header overhead |

Initialize with [noxtls_dtls13_context_init](./api/dtls13#noxtls_dtls13_context_init). Configure the shared DTLS base via [DTLS API](./api/dtls) (MTU, retransmit, ACK range limit).

:::caution Interoperability note
DTLS 1.3 wire format and key derivation changed to align with RFC 9147. Peers built before this alignment are not interoperable with RFC 9147-conformant builds. In 0.3.0, records that carry a connection ID also use the RFC 9147 unified header order (connection ID directly after the first byte, then the sequence number and length), so links that negotiate connection IDs need both ends upgraded.
:::

## Extensions and security properties (summary)

| RFC | Feature | TLS 1.2 | TLS 1.3 | DTLS |
|-----|---------|---------|---------|------|
| 5746 | Secure renegotiation | Yes | N/A | N/A |
| 6066 | SNI | Yes | Yes | Yes |
| 6066 | Max fragment length | Yes | No | No |
| 6066 | OCSP stapling | Yes | No | No |
| 7366 | Encrypt-then-MAC | Yes | N/A | N/A |
| 7627 | Extended Master Secret | Yes | N/A | N/A |
| 5077 | Session tickets | Yes | Yes | Yes (TLS 1.3 path) |
| 7301 | ALPN | Yes | Yes | Yes |
| 8449 | Record size limit | No | Yes | Yes |
| 9146 / 9147 | Connection ID | No | No | DTLS 1.3 |
| 6520 | Heartbeat | Partial | No | No |
| 7250 | Raw public keys | Yes | No | No |

Extension constants exist for SCT, certificate compression, delegated credentials, and token binding; dedicated handling is not yet complete.

## Post-quantum TLS

When `NOXTLS_FEATURE_ML_KEM` and `NOXTLS_FEATURE_ML_DSA` are enabled:

- TLS 1.3 key shares include standalone ML-KEM groups and X25519+ML-KEM hybrids. Some experimental hybrids use private-use code points.
- TLS 1.3 signatures: ML-DSA-65 / ML-DSA-87 and RSA+ML-DSA composites.

See [Quantum crypto](./quantum-crypto), [TLS 1.3 PQC](./api/tls13_pqc), [ML-KEM](./api/mlkem), and [ML-DSA](./api/mldsa).

## Architecture

- The base context ([tls_context_t](./api/tls.md#tls_context_t)) holds the role (client or server), version, I/O callbacks and shared record state.
- Version-specific contexts extend the base: [tls12_context_t](./api/tls12.md) and [tls13_context_t](./api/tls13.md). A DTLS context is the same type, initialized with `noxtls_dtls12_context_init()` or `noxtls_dtls13_context_init()`.
- The unified connection ([noxtls_tls_connection_t](./api/tls_unified.md#noxtls_tls_connection_t)) wraps one TLS 1.2 or TLS 1.3 context and negotiates the version.
- I/O is callback-based. You implement a send and a receive function and register them with [noxtls_tls_set_io_callbacks](./api/tls.md#noxtls_tls_set_io_callbacks). The library never touches a socket.
- A server that accepts several versions uses [noxtls_tls_connection_accept](./api/tls_unified.md#noxtls_tls_connection_accept), or [noxtls_tls_detect_version](./api/tls.md#noxtls_tls_detect_version) with version-specific contexts.

## Which API to use

| You need | Use |
|----------|-----|
| TLS over TCP, either version | [Unified API](./api/tls_unified.md) |
| TLS 1.3 only, PSK, 0-RTT, exporters, connection diagnostics | [TLS 1.3 API](./api/tls13.md) |
| TLS 1.2 only, OCSP stapling, raw public keys, renegotiation | [TLS 1.2 API](./api/tls12.md) |
| DTLS | [DTLS 1.3](./api/dtls13.md) or [DTLS 1.2](./api/dtls12.md), with the [DTLS common API](./api/dtls.md) |

## Task guides

Step-by-step instructions with code are in the guides, not on this page.

| Task | Guide |
|------|-------|
| First TLS client | [Your first TLS client](./start-here/tls-client.md) |
| First TLS server | [Your first TLS server](./start-here/https-server.md) |
| First DTLS endpoint | [Your first DTLS endpoint](./start-here/dtls-embedded.md), [DTLS 1.3 guide](./dtls13.md) |
| Load trust anchors, hostname check, CRL, pinning | [Certificate verification](./guides/certificate-verification.md) |
| Client certificates | [Mutual TLS](./guides/mutual-tls.md) |
| Pre-shared keys | [Pre-shared keys](./guides/psk.md) |
| Tickets and 0-RTT | [Session resumption and 0-RTT](./guides/session-resumption.md) |
| Event loops, `WANT_READ` and `WANT_WRITE` | [Nonblocking I/O](./guides/nonblocking-io.md) |
| Classify return codes, read alerts | [Error handling and return codes](./guides/error-handling.md) |

## Configuration

| Setting | Where |
|---------|-------|
| Protocol versions and roles | `NOXTLS_CFG_FEATURE_TLS12`, `NOXTLS_CFG_FEATURE_TLS13`, `NOXTLS_CFG_FEATURE_DTLS`, see the [configuration guide](./configuration-guide.md) |
| Certificates | DER in the context, chain verification through the [certificates API](./api/certs.md). Needs `NOXTLS_FEATURE_CERT` and the public-key algorithms of your chain. |
| Cipher preference | [noxtls_tls13_set_prefer_chacha20](./api/tls13.md#noxtls_tls13_set_prefer_chacha20) |
| External PSK (TLS 1.3) | [tls13_set_external_psk](./api/tls13.md#tls13_set_external_psk) |
| Buffer sizes | `NOXTLS_TLS_MAX_RECORD_SIZE` and `NOXTLS_TLS_MAX_HANDSHAKE_SIZE`, described in [Memory usage](./memory-usage.md) |
| Post-quantum | `NOXTLS_CFG_FEATURE_ML_KEM`, `NOXTLS_CFG_FEATURE_ML_DSA` |

## Interoperability testing

The TLS stack is exercised against OpenSSL, the BoringSSL test runner (BoGo) and tlsfuzzer scripts, in addition to the unit and loopback tests under `ut/`.

## API reference

- [TLS API (common)](./api/tls.md): base context, I/O, alerts, version detection.
- [TLS API (unified)](./api/tls_unified.md): single connection, automatic TLS 1.2 or 1.3.
- [TLS 1.2 API](./api/tls12.md) and [TLS 1.3 API](./api/tls13.md): version-specific contexts.
- [TLS 1.3 PQC](./api/tls13_pqc.md): post-quantum groups and signature schemes.
- [DTLS API](./api/dtls.md), [DTLS 1.2 API](./api/dtls12.md), [DTLS 1.3 API](./api/dtls13.md).
- [Return codes](./api/return_codes.md).

## Sample applications

- [HTTPS client](./applications/app_https_client) and [HTTPS server](./applications/app_https_server): TLS over TCP.
- [TLS test](./applications/app_tls_test): Demos and tests.
- [Your first DTLS endpoint](./start-here/dtls-embedded.md): a DTLS 1.3 PSK client and server over UDP. [DTLS PSK demo](./applications/app_dtls_psk_demo.md) and [DTLS PSK test](./applications/app_dtls_psk_test.md) walk through DTLS handshake messages in one process.

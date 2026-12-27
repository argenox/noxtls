---
title: Security Fixes in 0.4.0
description: "Security hardening in NoxTLS 0.4.0: the 60 findings of the second deep security audit (NX-B01 to NX-B60) by area, and the behaviour changes to check when you upgrade."
---

# Security fixes in NoxTLS 0.4.0

NoxTLS 0.4.0 resolves all 60 findings of the second round of the deep security audit, identified as NX-B01 to NX-B60, and one finding carried over from the first round, NX-A25. This page groups them by area and lists the behaviour changes you should check when you upgrade.

Everything here is taken from the 0.4.0 entry of the project changelog (`docs/changelog.json`) and the release commit. The changelog groups the findings into the six resolved-issue records below. It does not assign a severity rating or a CVE identifier to any finding, and this page does not add any. The full list of changes is in the [release notes](./release-notes.md).

To report a suspected vulnerability, see [Reporting a vulnerability](./security-reporting.md).

## Summary

| Record | Area | Findings |
|---|---|---|
| NOXTLS-RI-0.4.0-01 | [TLS 1.3 HQC key share on HelloRetryRequest](#tls-13-hqc-key-share-on-helloretryrequest) | NX-A25 |
| NOXTLS-RI-0.4.0-02 | [TLS 1.3, DTLS 1.3, record layer and unified API](#tls-13-dtls-13-record-layer-and-unified-api) | NX-B01 to NX-B16, NX-B22, NX-B23, NX-B43, NX-B45, NX-B46, NX-B48, NX-B58 |
| NOXTLS-RI-0.4.0-03 | [TLS 1.2, DTLS 1.2 and OCSP stapling](#tls-12-dtls-12-and-ocsp-stapling) | NX-B13, NX-B17 to NX-B21, NX-B47, NX-B48, NX-B57 |
| NOXTLS-RI-0.4.0-04 | [X.509, ASN.1, Base64 and the certificate writer](#x509-asn1-base64-and-the-certificate-writer) | NX-B28 to NX-B33, NX-B51 to NX-B53, NX-B59 |
| NOXTLS-RI-0.4.0-05 | [Post-quantum and core cryptography, DRBG and static allocator](#post-quantum-and-core-cryptography-drbg-and-static-allocator) | NX-B24 to NX-B27, NX-B44, NX-B49, NX-B50, NX-B55, NX-B56, NX-B58 |
| NOXTLS-RI-0.4.0-06 | [Hardware crypto backends and platform ports](#hardware-crypto-backends-and-platform-ports) | NX-B34 to NX-B42, NX-B54, NX-B60 |

NX-B13, NX-B48 and NX-B58 each appear in two records because the fix touched two areas. The six records cover 60 distinct NX-B findings.

## Who should upgrade

Every product on an earlier release should plan the upgrade. The hardening covers the default TLS 1.3 and TLS 1.2 paths, certificate parsing and verification, and the core public-key code, so it is not limited to optional features.

Upgrade with priority if your product does any of the following on an earlier release:

- accepts 0-RTT early data
- runs a DTLS 1.3 server reachable from untrusted networks
- uses TLS 1.2 session tickets on a server that hosts more than one name
- relies on OCSP stapling, CRLs or Name Constraints for a trust decision
- requires client certificates
- uses a hardware crypto backend on EFR32xG2x, nRF54, STM32, ESP32 or NoxV, or an ATECC608

## Behaviour changes to check

These changes can affect a working application. Test them before you deploy.

| Change | What to check |
|---|---|
| 0-RTT is accepted only after an explicit opt-in, and a ticket is consumed on first use | A server that expects early data must call `noxtls_tls13_set_max_early_data_size()`. A client cannot reuse one ticket for several early-data attempts. |
| Mutual TLS enforces Extended Key Usage | Under an explicit client verify policy, a client certificate must permit client authentication. Reissue certificates that carry an EKU extension without it. |
| TLS 1.2 tickets are bound to the server name | A ticket issued for one name is not accepted for another. Expect a full handshake in that case. |
| TLS 1.2 rejects unsolicited extensions and refuses an unsigned DHE or ECDHE key exchange | Peers that relied on either fail the handshake. Compliant peers are unaffected. |
| OCSP stapled responses are verified in full | A stapled response with a bad signature, a wrong CertID or a stale validity window now fails. Check the responses your servers staple. |
| Name Constraints are enforced, RSA key sizes are validated, and the path builder backtracks | Chains that violate a Name Constraint or use an out-of-range RSA key are rejected. |
| The number of intermediates a peer may present is limited before parsing | The limit is `NOXTLS_X509_MAX_PRESENTED_CERTS` (16). Longer chains are rejected. |
| Ed25519 and Ed448 reject small-order public keys | Verification with such a key fails. |
| GHASH is constant-time by default | Software AES-GCM is slower outside the `performance` side-channel profile. See [side-channel profiles](./configuration-guide.md#side-channel-profiles). |
| RSA key generation uses 40 rounds of randomized Miller-Rabin | Key generation takes longer. |
| DTLS 1.3 enforces AEAD usage limits and the 48-bit sequence space | A very long-lived association must update keys or reconnect before the limit. |

No public function was removed for these fixes according to the changelog. If your code depended on one of the rejected behaviours, the symptom is a handshake or verification failure with a specific return code. See [Error handling](./guides/error-handling.md).

## Findings by area

### TLS 1.3 HQC key share on HelloRetryRequest

- Record: NOXTLS-RI-0.4.0-01 (NX-A25).
- Affected: TLS 1.3 clients built with `NOXTLS_CFG_FEATURE_HQC=ON`. HQC is new in 0.4.0, so no earlier release is affected.
- Fix: NULL guards were added, and a client frees its earlier HQC key shares when it receives a HelloRetryRequest. This removes a NULL dereference and a memory leak on that path.

### TLS 1.3, DTLS 1.3, record layer and unified API

- Record: NOXTLS-RI-0.4.0-02.
- Findings: NX-B01 to NX-B16, NX-B22, NX-B23, NX-B43, NX-B45, NX-B46, NX-B48, NX-B58.
- Affected: TLS 1.3 and DTLS 1.3 clients and servers, and applications that use the unified connection API or automatic version selection.

What was hardened:

- 0-RTT: acceptance is gated on an explicit opt-in, a ticket is consumed on single use, and the empty `early_data` extension uses the RFC 8446 wire framing.
- DTLS 1.3 connection IDs: a new connection ID is promoted only after the record that carries it passes AEAD authentication.
- DTLS 1.3 anti-amplification is enforced for the encrypted flight.
- DTLS 1.3 enforces the 48-bit sequence number space and the AEAD confidentiality limits.
- DTLS 1.3 validates epochs strictly and rejects inner application data during the handshake.
- Epoch 0 replay and ACK handling were hardened against poisoning.
- Plaintext alerts, coalesced record boundaries, NewSessionTicket and HelloRetryRequest invariants were tightened.
- Mutual TLS enforces Extended Key Usage.
- CNSA 2.0 strict negotiation was corrected.
- State handling in the unified and automatic-version wrappers was corrected.

The release commit also records these changes in the same area: TLS 1.3 PSK selection is bounded to one parse per ClientHello, and a clientAuth EKU is required for explicit mutual TLS policies.

### TLS 1.2, DTLS 1.2 and OCSP stapling

- Record: NOXTLS-RI-0.4.0-03.
- Findings: NX-B13, NX-B17 to NX-B21, NX-B47, NX-B48, NX-B57.
- Affected: TLS 1.2 and DTLS 1.2 clients and servers.

What was hardened:

- An inverted guard on ChangeCipherSpec before Finished was fixed.
- Error handling in client session resumption was fixed.
- Session tickets are bound to the server name, so a ticket cannot be used across names.
- Stapled OCSP responses are verified in full against RFC 6960: the DER response, its signature, the CertID and freshness.
- Unsolicited extensions are rejected.
- ClientHello extension handling accepts larger extension blocks.
- A fallback to an unsigned DHE or ECDHE key exchange is blocked.
- Mutual TLS enforces Extended Key Usage.

### X.509, ASN.1, Base64 and the certificate writer

- Record: NOXTLS-RI-0.4.0-04.
- Findings: NX-B28 to NX-B33, NX-B51 to NX-B53, NX-B59.
- Affected: every configuration that parses, verifies or writes certificates, CRLs or PEM data.

What was hardened:

- ASN.1 length decoding handles overflow and errors.
- CRL serial number comparison was corrected.
- The certification path builder backtracks, so a wrong first candidate issuer does not end the search.
- RSA key sizes are validated.
- Name Constraints are enforced.
- Base64 decoding checks lengths.
- The certificate writer produces strict DER.
- ML-DSA PKCS#8 keys are tested for round trip against RFC 9881.

The release commit also records that the number of presented intermediates is limited before certificate parsing.

### Post-quantum and core cryptography, DRBG and static allocator

- Record: NOXTLS-RI-0.4.0-05.
- Findings: NX-B24 to NX-B27, NX-B44, NX-B49, NX-B50, NX-B55, NX-B56, NX-B58.
- Affected: applications that use the listed algorithms, and builds with the static pool allocator.

What was hardened:

- Falcon signing uses constant-time software IEEE-754 arithmetic.
- P-256 Solinas reduction and Jacobian arithmetic are branchless.
- HQC peak finding and the ML-DSA rejection loop are branchless.
- GHASH is constant-time by default.
- RSA primality testing uses 40 rounds of randomized Miller-Rabin.
- The XMSS BDS parameter `k` is bounds checked.
- Ed25519 and Ed448 reject small-order public keys.
- The static allocator checks bounds, and its global state can be protected with `NOXTLS_MEM_LOCK()` and `NOXTLS_MEM_UNLOCK()`. See [Threading](./guides/threading.md#static-pool-allocator-lock).

### Hardware crypto backends and platform ports

- Record: NOXTLS-RI-0.4.0-06.
- Findings: NX-B34 to NX-B42, NX-B54, NX-B60.
- Affected: builds that enable the named hardware backend. Software-only builds are not affected.

| Backend | Hardening |
|---|---|
| EFR32xG2x | SEMAILBOX stale RXINT verification and DPA masking |
| nRF54x | DMA bounds |
| STM32 F4, H7 and U5 | Peripheral locking and TrustZone non-secure guards |
| ESP32 | ECC cache synchronization. The release commit also records wiping of ESP32-S31 ECDSA and ECC output on a PKA failure. |
| CryptoCell 312 | Fault-flag checks |
| ATECC608 | Rejection of an all-zero ECDH result, and slot release |
| NoxV | Key register zeroization |

## Other security-relevant changes in 0.4.0

These are listed in the changelog as changes, not as audit findings.

- The NoxV AES single-block path waits a bounded time for the engine to be idle and rejects a denied START, with the interrupt state restored on every path.
- CNSA 2.0 conformance profiles for TLS 1.3 and DTLS 1.3 were added, with strict and prefer modes.

## Recommendation from the changelog

For a CNSA 2.0 deployment, use strict mode. `NOXTLS_TLS13_CNSA2_STRICT` is a mode value, not a build macro. Pass it to `noxtls_tls_connection_set_cnsa2_mode()` or `noxtls_tls13_set_cnsa2_mode()` before the handshake, or build the `cnsa2_tls13` profile, in which every TLS 1.3 context is strict. See [CNSA 2.0 integration](./cnsa2-integration.md).

## Related

- [Security fixes in 0.3.0](./security-fixes-0.3.0.md)
- [Security considerations](./security.md)
- [Release notes](./release-notes.md)

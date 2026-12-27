---
sidebar_position: 8
title: Release Notes
---

# Release Notes

This page describes changes, fixes, and known issues for **NoxTLS 0.4.0**.

For source and binary artifacts, see [Releases on GitHub](https://github.com/argenox/noxtls/releases).

Use the **version dropdown** in the navbar to view docs (and release notes) for other versions.

---

## 0.4.0

**Release date:** 2026-12-20

### Changes

- Added CNSA 2.0 TLS 1.3 and DTLS 1.3 conformance profiles (strict/prefer modes, ML-DSA-87 certificate chain and revocation policy, firmware verification and rollback protection, pinned NIST ACVP tests).
- Added HQC v5.1.0 KEM (HQC team specification, pending NIST FIPS) and HQC groups in TLS 1.3 and DTLS 1.3 on private-use codepoints 0xFE50-0xFE58, with NULL guards and prior client key-share cleanup on HelloRetryRequest (NX-A25).
- NoxV AES single-block encrypt now bounded-waits for idle and rejects denied START with balanced IRQ restore; NoxV P-256 port adds optional noxtls_noxv_ecc_p256_available() hook.
- TLS 1.3 / DTLS 1.3 hardening (NX-B01..NX-B16, NX-B22..NX-B23, NX-B43, NX-B45..NX-B46, NX-B48, NX-B58): gated 0-RTT on explicit opt-in and single-use ticket consumption with RFC 8446 empty early_data wire framing; deferred DTLS 1.3 CID promotion until after AEAD auth; enforced DTLS 1.3 encrypted-flight anti-amplification, 48-bit sequence and AEAD confidentiality limits, strict epoch validation, and rejection of inner APPLICATION_DATA during handshake; hardened epoch-0 replay/ACK handling, plaintext alerts, coalesced record boundaries, mTLS EKU enforcement, CNSA 2.0 strict negotiation, and unified/auto wrapper state.
- TLS 1.2 / DTLS 1.2 hardening (NX-B13, NX-B17..NX-B21, NX-B47..NX-B48, NX-B57): fixed inverted CCS guard, client session-resume error handling, cross-SNI ticket binding, and full RFC 6960 DER OCSP response/signature/CertID/freshness verification; rejected unsolicited extensions, enlarged ClientHello extension handling, blocked unsigned DHE/ECDHE fallback, and enforced mTLS EKU.
- X.509 & ASN.1 hardening (NX-B28..NX-B33, NX-B51..NX-B53, NX-B59): hardened asn1_get_length overflow/error handling, CRL serial comparison, backtracking path builder, RSA key size validation, Name Constraints enforcement, Base64 length checks, strict DER encoding in x509_write, and RFC 9881 ML-DSA PKCS#8 round-trip testing.
- PQC, core crypto & memory hardening (NX-B24..NX-B27, NX-B44, NX-B49..NX-B50, NX-B55..NX-B56, NX-B58): constant-time software IEEE-754 Falcon signing, branchless P-256 Solinas/Jacobian arithmetic, branchless HQC peak finding and ML-DSA rejection loop, constant-time GHASH default, 40-round randomized RSA Miller-Rabin primality testing, XMSS BDS k bounds validation, Ed25519/Ed448 small-order public key rejection, static allocator bounds and NOXTLS_MEM_LOCK support.
- Hardware accelerator & platform port hardening (NX-B34..NX-B42, NX-B54, NX-B60): hardened EFR32xG2x SEMAILBOX stale RXINT verification and DPA masking, nRF54x DMA bounds, STM32 F4/H7/U5 peripheral locking and TrustZone NS guards, ESP32 ECC cache synchronization, CC312 fault-flag checks, ATECC608 zero-ECDH and slot release, and NoxV key register zeroization.

### Fixed / Resolved

- TLS 1.3 HQC HelloRetryRequest key-share NULL guard and leak fix (NX-A25).
- NoxV AES single-block busy/START-denied race.
- Round 2 deep security audit findings NX-B01 through NX-B60 across protocol, X.509/ASN.1, PQC/core crypto, memory allocators, and hardware accelerator backends.

### Known issues / Open

- (None recorded.)
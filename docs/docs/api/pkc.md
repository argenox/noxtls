---
sidebar_position: 25
title: Public key crypto
description: "NoxTLS Public key crypto C API reference for embedded TLS, DTLS, and cryptography."
---

# Public key crypto

:::warning NSA CNSA 2.0 - Transition Away from Classical Public-Key Algorithms
The NSA (CNSA 2.0) and NIST (IR 8547) have identified all classical asymmetric algorithms - including **ECC (P-256, P-384, P-521)**, **RSA**, **DSA**, **Diffie-Hellman (FFDHE)**, **X25519/X448**, and **Ed25519/Ed448** - as **vulnerable to cryptanalytically relevant quantum computers (CRQCs)** via Shor's algorithm. System designers building new or long-lived products should actively move away from classical-only public-key cryptography toward post-quantum replacements: **[ML-KEM](/docs/api/mlkem)** (FIPS 203) for key establishment and **[ML-DSA](/docs/api/mldsa)** (FIPS 204) / **[SLH-DSA](/docs/api/slhdsa)** (FIPS 205) for digital signatures. See [Post Quantum Crypto (PQC)](/docs/quantum-crypto) and [CNSA 2.0 TLS Readiness](/docs/cnsa2-readiness).
:::

Public key cryptography is split into:

- **[ECC (Elliptic curve crypto)](/docs/api/ecc)** - Curves, points, keys, ECDH, ECDSA, and bignum helpers.
- **[RSA](/docs/api/rsa)** - Key generation, encryption, decryption, and signatures.
- **[DSA](/docs/api/dsa)** - Digital Signature Algorithm (FIPS 186-4): domain parameters, key generation, signing, and verification.
- **[Diffie-Hellman (FFDHE)](/docs/api/dh)** - Finite-field DH group parameters, key generation, shared secret.
- **[X25519](/docs/api/x25519)** - Curve25519 key agreement.
- **[X448](/docs/api/x448)** - Curve448 key agreement.
- **[Ed25519](/docs/api/ed25519)** - EdDSA signatures over Curve25519.
- **[Ed448](/docs/api/ed448)** - EdDSA signatures over Curve448.
- **[ML-KEM](/docs/api/mlkem)** - Post-quantum key encapsulation (FIPS 203).
- **[ML-DSA](/docs/api/mldsa)** - Post-quantum signatures (FIPS 204).
- **[SLH-DSA](/docs/api/slhdsa)** - Stateless hash-based post-quantum signatures (FIPS 205).

## Enablement flags

Key build flags:

- `NOXTLS_CFG_FEATURE_PKC` (base PKC)
- `NOXTLS_CFG_FEATURE_RSA`, `NOXTLS_CFG_FEATURE_ECC`, `NOXTLS_CFG_FEATURE_DSA`, `NOXTLS_CFG_FEATURE_DH`
- `NOXTLS_CFG_FEATURE_X25519`, `NOXTLS_CFG_FEATURE_X448`
- `NOXTLS_CFG_FEATURE_ED25519`, `NOXTLS_CFG_FEATURE_ED448`
- `NOXTLS_CFG_FEATURE_ML_KEM`, `NOXTLS_CFG_FEATURE_ML_DSA`

Dependency checks are enforced by [Build Configuration Checks](/docs/api/build_config).

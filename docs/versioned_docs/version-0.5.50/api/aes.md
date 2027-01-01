---
sidebar_position: 1
title: AES
description: "NoxTLS AES C API reference for embedded TLS, DTLS, and cryptography."
---

# AES

:::caution NSA CNSA 2.0 — Move from AES-128 to AES-256 for Quantum Resistance
Under **NSA CNSA 2.0**, only **AES-256** is approved for quantum-resistant symmetric encryption (Grover's algorithm reduces effective brute-force search margin on smaller key sizes). **AES-128** and **AES-192** are **not** CNSA 2.0 compliant. System designers targeting long-lived deployments or CNSA 2.0 readiness should move away from AES-128 and standardize on **AES-256** (with an authenticated mode such as **[AES-256-GCM](/docs/api/aes_gcm)**). See [CNSA 2.0 TLS Readiness](/docs/cnsa2-readiness).
:::

**AES** (Advanced Encryption Standard) is a 128-bit block cipher with 128-, 192-, and 256-bit key sizes. NoxTLS supports ECB, CBC, CTR, CFB, OFB, GCM, CCM, and XTS modes.

## Modes of operation

| Mode | Description |
|------|-------------|
| [**AES - ECB**](/docs/api/aes_ecb) | Electronic Codebook — single-block or deterministic use only |
| [**AES - CBC**](/docs/api/aes_cbc) | Cipher Block Chaining |
| [**AES - CTR**](/docs/api/aes_ctr) | Counter mode (stream) |
| [**AES - CFB**](/docs/api/aes_cfb) | Cipher Feedback (stream) |
| [**AES - OFB**](/docs/api/aes_ofb) | Output Feedback (stream) |
| [**AES - GCM**](/docs/api/aes_gcm) | Galois/Counter Mode (authenticated) |
| [**AES - CCM**](/docs/api/aes_ccm) | Counter with CBC-MAC (authenticated) |
| [**AES - XTS**](/docs/api/aes_xts) | XEX-based tweaked codebook (e.g. disk encryption) |
| [**AES Key Wrap**](./aes_keywrap.md) | RFC 3394 key wrap/unwrap with a key-encryption key (new in 0.3.0) |

## Shared API (streaming and types)

For incremental processing and shared types (context, key type, mode enum), see **[AES (shared)](/docs/api/aes_shared)** — `noxtls_aes_init()`, `noxtls_aes_update()`, `noxtls_aes_final()` and common definitions.

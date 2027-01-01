---
sidebar_position: 27
title: RSA
description: "NoxTLS RSA C API reference for embedded TLS, DTLS, and cryptography."
---

# RSA

:::warning NSA CNSA 2.0 - Quantum-Vulnerable (Move Away from Classical RSA)
The NSA (CNSA 2.0) and NIST (IR 8547) classify **all classical RSA key sizes (RSA-2048, RSA-3072, RSA-4096)** as **vulnerable to cryptanalytically relevant quantum computers** via Shor's algorithm (with RSA-2048 already below CNSA 1.0 requirements and all RSA slated for phase-out). System designers should move away from RSA in new and long-lived systems, retaining it only for legacy PKI interoperability while migrating key establishment to **[ML-KEM](/docs/api/mlkem)** (FIPS 203) and digital signatures to **[ML-DSA](/docs/api/mldsa)** (FIPS 204) or **[SLH-DSA](/docs/api/slhdsa)** (FIPS 205). See [Post Quantum Crypto (PQC)](/docs/quantum-crypto) and [CNSA 2.0 TLS Readiness](/docs/cnsa2-readiness).
:::

RSA key generation, encryption, decryption, and signatures.

## Algorithm overview

RSA is an integer-factorization-based public-key scheme that supports encryption/decryption and digital signatures. Security relies on sufficiently large key sizes and modern padding/signature schemes (for example OAEP/PSS in broader usage contexts).

## Pros and cons

**Pros**

- Very mature ecosystem and broad interoperability across legacy and modern systems.
- Flexible primitive used for both encryption and signatures.
- Well understood operationally with extensive tooling support.

**Cons**

- Larger keys and slower private-key operations compared with modern ECC/EdDSA options.
- Incorrect padding/mode choices can cause serious vulnerabilities.
- Not ideal for constrained devices or high-throughput signature workloads.

## When to use

- Use when compatibility with existing PKI or legacy systems is required.
- Prefer modern signature mode (RSA-PSS) for new signature workflows.
- For new designs prioritizing speed and compact keys, Ed25519/ECC is often preferred.

## Types

### rsa_key_t

RSA key pair (public and private components). Initialized with [noxtls_rsa_key_init](#noxtls_rsa_key_init), generated with [noxtls_rsa_key_generate](#noxtls_rsa_key_generate), freed with [noxtls_rsa_key_free](#noxtls_rsa_key_free).

### rsa_key_size_t

RSA key size (e.g. 2048, 4096 bits). Used when initializing or generating an [rsa_key_t](#rsa_key_t).

## API

### `noxtls_rsa_key_init`

```c
noxtls_return_t noxtls_rsa_key_init(rsa_key_t *key, rsa_key_size_t key_size);
```

Initialize RSA key structure. `key` is [rsa_key_t](#rsa_key_t); `key_size` is [rsa_key_size_t](#rsa_key_size_t).

### `noxtls_rsa_key_generate`

```c
noxtls_return_t noxtls_rsa_key_generate(rsa_key_t *key, rsa_key_size_t key_size);
```

Generate RSA key pair. `key` is [rsa_key_t](#rsa_key_t); `key_size` is [rsa_key_size_t](#rsa_key_size_t).

The top two bits of each prime are set, so the modulus always has exactly `key_size` bits
(earlier releases set one bit and returned a one-bit-short modulus for about 39% of keys); p and
q are checked to differ. On failure the key components are wiped.

**Returns:** [noxtls_return_t](/docs/api/return_codes): [NOXTLS_RETURN_SUCCESS](/docs/api/return_codes) on success.

### `noxtls_rsa_key_free`

```c
noxtls_return_t noxtls_rsa_key_free(rsa_key_t *key);
```

Free RSA key structure. `key` is [rsa_key_t](#rsa_key_t).

**Returns:** [noxtls_return_t](/docs/api/return_codes): [NOXTLS_RETURN_SUCCESS](/docs/api/return_codes) on success.

### `noxtls_rsa_encrypt`

```c
noxtls_return_t noxtls_rsa_encrypt(const rsa_key_t *key, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint32_t *ciphertext_len);
```

RSA Encryption. `key` is [rsa_key_t](#rsa_key_t).

**Public-key validation.** Every public-key operation (`noxtls_rsa_encrypt`, `noxtls_rsa_verify`,
`noxtls_rsa_verify_pss`, `noxtls_rsa_verify_pss_digest`) and `noxtls_rsa_key_init_public` reject,
with `NOXTLS_RETURN_INVALID_PARAM` and before any exponentiation, an even modulus and a public
exponent that is even, below 3, or longer than `NOXTLS_RSA_MAX_PUBEXP_BYTES` significant bytes
(default 8, i.e. e &lt; 2^64). This bounds the cost of verifying with an untrusted key, for example
a certificate in a peer's chain that has not yet been validated. Override
`NOXTLS_RSA_MAX_PUBEXP_BYTES` at build time only if you must accept larger exponents.

**Returns:** [noxtls_return_t](/docs/api/return_codes): [NOXTLS_RETURN_SUCCESS](/docs/api/return_codes) on success.

### `noxtls_rsa_decrypt`

```c
noxtls_return_t noxtls_rsa_decrypt(const rsa_key_t *key, const uint8_t *ciphertext, uint32_t ciphertext_len, uint8_t *plaintext, uint32_t *plaintext_len);
```

RSA Decryption (PKCS#1 v1.5). `key` is [rsa_key_t](#rsa_key_t).

The private-key operation is blinded, uses constant-time reductions modulo the secret primes,
and is fault-checked. Unpadding is constant time: `*plaintext_len` is the size of `plaintext` on
input, and once the private-key operation has run, `min(*plaintext_len, key_bytes - 11)` bytes of
`plaintext` are always written (the message followed by zero bytes on success, all zeros when the
padding is invalid or the message does not fit). On failure `*plaintext_len` is set to 0. The
return code still reveals padding validity, so protocol code must not branch on it observably; the
TLS 1.2 RSA key exchange substitutes its random premaster secret by mask (RFC 5246 section 7.4.7.1).

**Returns:** [noxtls_return_t](/docs/api/return_codes): [NOXTLS_RETURN_SUCCESS](/docs/api/return_codes) on success.

### `noxtls_rsa_decrypt_crt_only`

```c
noxtls_return_t noxtls_rsa_decrypt_crt_only(const rsa_key_t *key, const uint8_t *ciphertext, uint32_t ciphertext_len, uint8_t *plaintext, uint32_t *plaintext_len);
```

RSA decrypt using CRT path only (for unit testing).

**Returns:** [noxtls_return_t](/docs/api/return_codes): [NOXTLS_RETURN_SUCCESS](/docs/api/return_codes) on success.

### `noxtls_rsa_sign`

```c
noxtls_return_t noxtls_rsa_sign(const rsa_key_t *key, const uint8_t *message, uint32_t message_len, uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo);
```

RSA Signature Generation. `key` is [rsa_key_t](#rsa_key_t); `hash_algo` is [noxtls_hash_algos_t](/docs/api/hash#noxtls_hash_algos_t).

### `noxtls_rsa_verify`

```c
noxtls_return_t noxtls_rsa_verify(const rsa_key_t *key, const uint8_t *message, uint32_t message_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo);
```

RSA Signature Verification. `key` is [rsa_key_t](#rsa_key_t); `hash_algo` is [noxtls_hash_algos_t](/docs/api/hash#noxtls_hash_algos_t).

**Returns:** [noxtls_return_t](/docs/api/return_codes): [NOXTLS_RETURN_SUCCESS](/docs/api/return_codes) on success.

### `noxtls_rsa_sign_pss`

```c
noxtls_return_t noxtls_rsa_sign_pss(const rsa_key_t *key, const uint8_t *message, uint32_t message_len, uint8_t *signature, uint32_t *signature_len, noxtls_hash_algos_t hash_algo);
```

Generate RSA-PSS signature (RFC 8017). Used by TLS 1.3 CertificateVerify and other modern RSA signing workflows.

**Returns:** [noxtls_return_t](/docs/api/return_codes).

### `noxtls_rsa_verify_pss`

```c
noxtls_return_t noxtls_rsa_verify_pss(const rsa_key_t *key, const uint8_t *message, uint32_t message_len, const uint8_t *signature, uint32_t signature_len, noxtls_hash_algos_t hash_algo);
```

Verify RSA-PSS signature (RFC 8017).

**Returns:** [noxtls_return_t](/docs/api/return_codes).

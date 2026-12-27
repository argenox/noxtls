---
title: API reference
description: "Index of the NoxTLS C API reference, grouped by module, with the rules used to generate and maintain the pages."
---

# API reference

The NoxTLS C API is organized by module. Start with [return codes](./return_codes.md): every function that can fail returns `noxtls_return_t`.

## Core

| Page | Contents |
| --- | --- |
| [Return codes](./return_codes.md) | `noxtls_return_t` values and their meaning |
| [Common](./common.md) | Memory, debug output, constant-time helpers, time |
| [Version macros](./version.md) | Compile-time version constants |
| [Build configuration checks](./build_config.md) | Compile-time feature dependency checks |
| [Utility](./utility.md) | Base64 and file helpers used by the sample applications |

## TLS, DTLS and certificates

| Page | Contents |
| --- | --- |
| [TLS common](./tls.md) | Types and helpers shared by all TLS versions |
| [TLS unified](./tls_unified.md) | Version-independent connection API |
| [TLS 1.3](./tls13.md), [TLS 1.2](./tls12.md), [TLS 1.0](./tls10.md), [TLS 1.1](./tls11.md) | Per-version APIs |
| [DTLS common](./dtls.md), [DTLS 1.3](./dtls13.md), [DTLS 1.2](./dtls12.md) | Datagram TLS |
| [TLS 1.3 PQC](./tls13_pqc.md) | Post-quantum and hybrid groups and signature schemes in TLS 1.3 |
| [Certificates](./certs.md) | X.509 parsing, verification and trust store |
| [Connection memory](./connection_memory.md) | Per-connection memory regions |

## Symmetric ciphers

| Page | Contents |
| --- | --- |
| [Encryption overview](./encryption.md) | Cipher and mode index |
| [AES](./aes.md) | AES modes: ECB, CBC, CTR, CFB, OFB, GCM, CCM, XTS, plus [key wrap](./aes_keywrap.md) and [CMAC](./aes_cmac.md) |
| [ChaCha20-Poly1305](./chacha20_poly1305.md), [ChaCha20](./chacha20.md) | Stream cipher and AEAD |
| [ARIA](./aria.md), [Camellia](./camellia.md) | Additional block ciphers |
| [DES and 3DES](./des.md), [RC4](./rc4.md) | Legacy ciphers |

## Hash, MAC, KDF and random numbers

| Page | Contents |
| --- | --- |
| [Message digest overview](./mdigest.md) | Digest index |
| [Common hash API](./hash.md) | Algorithm-independent hashing |
| [SHA-256](./sha256.md), [SHA-512](./sha512.md), [SHA-3 and SHAKE](./sha3.md), [BLAKE2](./blake2.md) | Current digests |
| [SHA-1](./sha1.md), [MD5](./md5.md), [MD4](./md4.md), [RIPEMD-160](./ripemd160.md) | Legacy digests |
| [HMAC](./hmac.md) | Keyed-hash message authentication |
| [Key derivation](./kdf.md) | HKDF (RFC 5869) and PBKDF2 (RFC 8018) |
| [DRBG](./drbg.md) | AES CTR_DRBG (NIST SP 800-90A) and entropy sources |

## Public key

| Page | Contents |
| --- | --- |
| [Public key overview](./pkc.md) | Algorithm index |
| [ECC](./ecc.md), [ECC opaque keys](./ecc_opaque.md) | Curves, ECDSA, ECDH, keys held outside the library |
| [RSA](./rsa.md), [DH](./dh.md), [DSA](./dsa.md) | Classical algorithms |
| [X25519](./x25519.md), [X448](./x448.md), [Ed25519](./ed25519.md), [Ed448](./ed448.md) | Curve25519 and Curve448 |
| [Firmware verification](./firmware.md) | Signed firmware manifests and boot authorization |

## Post-quantum and PAKE

| Page | Contents |
| --- | --- |
| [ML-KEM](./mlkem.md), [HQC](./hqc.md) | Key encapsulation |
| [ML-DSA](./mldsa.md), [SLH-DSA](./slhdsa.md), [Falcon](./falcon.md) | Stateless signatures |
| [LMS and HSS](./lms.md), [XMSS](./xmss.md) | Stateful hash-based signatures |
| [SPAKE2+ and Matter PASE](./spake2p.md), [EC-JPAKE](./ecjpake.md) | Password-authenticated key exchange |

## Page layout

Each API page follows the same order:

1. Purpose.
2. Header to include and the feature flags that enable the module.
3. Types and constants, with sizes.
4. A minimal example.
5. Functions: prototype, parameters with direction, size and ownership, return codes, notes.
6. Security notes.

## How the pages are maintained

Two kinds of pages live in `docs/docs/api`:

- Generated pages. `scripts/generate-api-docs-from-source.js` reads the Doxygen comments in `noxtls-lib/common`, `noxtls-lib/encryption`, `noxtls-lib/mdigest`, `noxtls-lib/certs` and `utility`, and writes one page per module plus the `encryption` and `mdigest` index pages. It documents every function that has a non-static prototype in a non-internal header. When a function is documented in both the header and the `.c` file, the header comment is used. Text in `docs/api-page-overrides/<page>.md` is inserted before the `## API` or `## Pages` section of the matching page. Do not edit a generated page directly: change the source comment or the override file.
- Hand-written pages. TLS, DTLS, public key, post-quantum, PAKE, KDF, DRBG and the `pkc` index page are edited directly. The generator skips `pkc` unless you pass `--include-manual`.

After you change a `@brief`, `@param` or `@return` comment, regenerate from the repository root and commit the result:

```bash
node scripts/generate-api-docs-from-source.js . docs/docs/api
python3 scripts/check_docs_style.py
```

To regenerate one page, add `--only=<page>`, for example `--only=aes_gcm`. To see which committed pages differ from the generator output without changing them, write to a scratch directory and compare:

```bash
node scripts/generate-api-docs-from-source.js . /tmp/api-gen/api --include-manual --skip=pkc --check=docs/docs/api --strict
```

The docs workflows run the same check with `--strict` and fail when a committed generated page differs from the generator output. Pull requests also run `scripts/check_docs_style.py`, which rejects em dashes, curly quotes, arrow glyphs and characters that MDX cannot parse.

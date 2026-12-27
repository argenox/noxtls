---
title: Architecture
description: "How the NoxTLS source tree is organized: library modules, their CMake targets, configuration headers, ports and sample applications."
---

# Architecture

NoxTLS is a C99 library split into modules. Each module is a directory under `noxtls-lib/` and builds as its own static library, so an application links only the modules it uses.

## Source layout

| Directory | CMake target | Contents |
| --- | --- | --- |
| `noxtls-lib/common` | `noxtls_common` | Memory allocation, debug output, constant-time helpers, time |
| `noxtls-lib/mdigest` | `noxtls_hash` | Hash algorithms: SHA-1, SHA-2, SHA-3 and SHAKE, BLAKE2, MD4, MD5, RIPEMD-160 |
| `noxtls-lib/mac` | `noxtls_mac` | HMAC |
| `noxtls-lib/kdf` | `noxtls_kdf` | Key derivation: HKDF and PBKDF2 |
| `noxtls-lib/encryption` | `noxtls_encryption` | Symmetric ciphers: AES, ARIA, Camellia, ChaCha20, DES, RC4 |
| `noxtls-lib/drbg` | `noxtls_drbg` | AES CTR_DRBG (NIST SP 800-90A) and entropy sources |
| `noxtls-lib/pkc` | `noxtls_pkc` | Public key cryptography: RSA, DH, DSA, ECC, ECDSA, ECDH, X25519, X448, Ed25519, Ed448, ML-KEM, HQC, ML-DSA, SLH-DSA, Falcon, LMS/HSS, XMSS, firmware verification |
| `noxtls-lib/pake` | `noxtls_pake` | Password-authenticated key exchange: SPAKE2+, Matter PASE, EC-JPAKE |
| `noxtls-lib/certs` | `noxtls_certificates` | ASN.1, X.509 parsing and verification, trust store |
| `noxtls-lib/tls` | `noxtls_tls` | TLS 1.0 to 1.3 and DTLS 1.2 and 1.3. See [TLS and DTLS overview](./tls.md) and the [TLS API](./api/tls.md) |
| `noxtls-lib/vendor` | none (compiled into the modules above when enabled) | Hardware acceleration backends for Espressif, Microchip ATECC608, Nordic, Silicon Labs and ST parts |

Outside the library:

| Directory | Contents |
| --- | --- |
| `utility/` | Base64 and file helpers used by the applications and tests (`noxtls_utility`) |
| `applications/` | Sample and test programs. They are not part of the library API. See [sample applications](./applications/README.md) |
| `ports/` | ESP-IDF component and Zephyr module |
| `ut/`, `tests/` | Unit tests and regression tests |
| `benchmarks/` | Size and speed benchmarks for embedded targets |

## Configuration

Three headers at the repository root define the build:

- `noxtls_config.h` holds every feature switch and tuning value, each with a default.
- `noxtls_check_config.h` rejects inconsistent combinations at compile time.
- `noxtls_version.h` holds the version macros.

CMake options set the same switches from the command line. `NOXTLS_PROFILE` selects a predefined feature set: `default`, `minimal_tls_client`, `tls_server_pki`, `crypto_only`, `fips_like_profile` or `cnsa2_tls13`. See the [configuration reference](./configuration-guide.md).

## Design

- C99. The top-level `CMakeLists.txt` sets `CMAKE_C_STANDARD` to 99 and requires it.
- Modular. Each module is a separate static library, and feature switches and profiles remove protocol versions and algorithms you do not use from the build.
- Suited to embedded targets. The portable build needs only a C compiler and the C standard library. With `NOXTLS_CONFIG_STATIC_MEMORY` set to 1, all memory is sized at build time and nothing reaches `malloc()`. See [memory usage](./memory-usage.md) and [static memory](./static-memory.md).
- Portable. You supply platform services such as the entropy source and the DRBG lock through callbacks. See the [porting reference](./porting-guide.md).

For the C API of each module, see the [API reference](./api/README.md).

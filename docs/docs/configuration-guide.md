---
sidebar_position: 6
title: Configuration Guide
description: "NoxTLS documentation: Configuration Guide."
---

# Configuration Guide

This guide describes how to configure NoxTLS for your build and target, including profile selection, feature gates, and post-quantum options.

## Overview

NoxTLS can be tailored to reduce code size and dependencies by enabling only required algorithms and protocol features. Configuration is typically done via:

- **CMake options** when using the provided CMake build
- **Preprocessor macros** when integrating with a custom build

## CMake options

When building with CMake, common knobs include:

| Option | Description | Default |
|--------|-------------|---------|
| `BUILD_APPLICATIONS` | Build sample/demo applications | `ON` |
| `NOXTLS_BUILD_MACOS_APPLICATION_SLICES` | macOS only: build apps for `arm64` and `x86_64` via target `noxtls_macos_application_slices` | `OFF` |
| `NOXTLS_APPLICATIONS_BINARY_DIR` | Output directory for application executables (defaults to `binary/` or `binary-<arch>/` on macOS) | `binary/` |
| `BUILD_TESTS` | Build unit/integration tests | `OFF` |
| `NOXTLS_PROFILE` | Preset feature profile (`default`, `minimal_tls_client`, `tls_server_pki`, `crypto_only`, `fips_like_profile`, `cnsa2_tls13`) | `default` |
| `NOXTLS_SIDECHANNEL_PROFILE` | Side-channel hardening profile (`performance`, `balanced`, `constant_time_strict`) | `balanced` |
| `NOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES` | Enable legacy TLS 1.2 / DTLS 1.2 suites: every CBC-mode (AES-CBC, ARIA-CBC, 3DES), static-RSA key exchange (`TLS_RSA_WITH_*`) and 3DES suite | `OFF` |
| `NOXTLS_CFG_TLS12_ENABLE_SHA1_SIGNATURES` | Enable SHA-1 signatures (rsa_pkcs1_sha1, ecdsa_sha1) in TLS 1.2 / DTLS 1.2 handshakes | `OFF` |
| `NOXTLS_CFG_FEATURE_ML_KEM` | Enable ML-KEM API and TLS PQ KEM paths | `OFF` |
| `NOXTLS_CFG_FEATURE_ML_DSA` | Enable ML-DSA API and TLS/X.509 PQ signatures | `OFF` |
| `NOXTLS_CFG_FEATURE_AES_ACCEL_NI` | Enable AES-NI block backend on x86/x64 targets | `OFF` |
| `NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE` | Enable ARMv8 AES block backend on Apple Silicon targets | `OFF` |
| `NOXTLS_CFG_FEATURE_CC13XX_AES_ACCEL` | Enable the CC13xx AES engine callback port ([details](./cc13xx-accelerator.md)) | `OFF` |
| `NOXTLS_CFG_FEATURE_CC13XX_P256_ACCEL` | Enable the CC13xx PKA (P-256) callback port | `OFF` |
| `NOXTLS_CFG_FEATURE_CC13XX_HW_ACCEL` | Umbrella: enable both CC13xx callback ports | `OFF` |
| `NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL` | Enable the STM32WB5x AES1, PKA and RNG backend ([details](./stm32wb-accelerator.md)) | `OFF` |

Run from the build directory:

```bash
cmake -B build -DOPTION_NAME=ON
cmake --build build
```

Or use `ccmake build` / `cmake -L` to inspect cached variables.

Example:

```bash
cmake -S noxtls -B noxtls/build -DNOXTLS_PROFILE=crypto_only -DBUILD_APPLICATIONS=OFF
cmake --build noxtls/build
```

Strict timing-hardening example:

```bash
cmake -S noxtls -B noxtls/build -DNOXTLS_SIDECHANNEL_PROFILE=constant_time_strict -DBUILD_APPLICATIONS=OFF
cmake --build noxtls/build
```

AES hardware acceleration examples (build-targeted selection):

```bash
# x86/x64 build with AES-NI backend
cmake -S noxtls -B noxtls/build-aesni \
  -DNOXTLS_CFG_FEATURE_AES_ACCEL_NI=ON \
  -DNOXTLS_CFG_FEATURE_AES_ACCEL_APPLE=OFF
cmake --build noxtls/build-aesni

# Apple Silicon build with ARMv8 AES backend
cmake -S noxtls -B noxtls/build-apple-aes \
  -DNOXTLS_CFG_FEATURE_AES_ACCEL_NI=OFF \
  -DNOXTLS_CFG_FEATURE_AES_ACCEL_APPLE=ON
cmake --build noxtls/build-apple-aes
```

macOS application binaries for both Apple Silicon and Intel:

```bash
cmake -S noxtls -B noxtls/build -DNOXTLS_BUILD_MACOS_APPLICATION_SLICES=ON
cmake --build noxtls/build --target noxtls_macos_application_slices
# binary-arm64/ and binary-x86_64/
```

## Feature-gate model

`noxtls` uses CMake-side config flags (for example `NOXTLS_CFG_FEATURE_*`) that map to compile-time feature macros (`NOXTLS_FEATURE_*`).

Examples:

- `NOXTLS_CFG_FEATURE_TLS` -> `NOXTLS_FEATURE_TLS`
- `NOXTLS_CFG_FEATURE_CERT` -> `NOXTLS_FEATURE_CERT`
- `NOXTLS_CFG_FEATURE_PKC` -> `NOXTLS_FEATURE_PKC`
- `NOXTLS_CFG_FEATURE_ML_KEM` -> `NOXTLS_FEATURE_ML_KEM`
- `NOXTLS_CFG_FEATURE_ML_DSA` -> `NOXTLS_FEATURE_ML_DSA`
- `NOXTLS_CFG_FEATURE_AES_ACCEL_NI` -> `NOXTLS_FEATURE_AES_ACCEL_NI`
- `NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE` -> `NOXTLS_FEATURE_AES_ACCEL_APPLE`
- `NOXTLS_CFG_FEATURE_CC13XX_AES_ACCEL` -> `NOXTLS_FEATURE_CC13XX_AES_ACCEL`
- `NOXTLS_CFG_FEATURE_CC13XX_P256_ACCEL` -> `NOXTLS_FEATURE_CC13XX_P256_ACCEL`
- `NOXTLS_CFG_FEATURE_CC13XX_HW_ACCEL` -> `NOXTLS_FEATURE_CC13XX_HW_ACCEL` (umbrella; enables both ports)

Use [Build Configuration Checks](/docs/api/build_config) for dependency rules enforced by `noxtls_check_config.h`.

## Optional components

- **Encryption**: AES, ARIA, Camellia, ChaCha20 — include only the source files for the algorithms you use.
- **Message digests**: SHA-1, SHA-256, SHA-512, SHA-3, MD5, etc. — same approach; link only what you need.
- **Public key crypto**: RSA, ECC, ECDSA, ECDH, X25519/X448, EdDSA, ML-KEM, ML-DSA.
- **TLS / DTLS**: Omit TLS-related sources and dependencies if you use NoxTLS only for crypto primitives.
- **X.509 / certificates**: Optional; required only if you verify or parse certificates.

Reducing enabled features and algorithms reduces footprint and attack surface.

## TLS 1.2 secure defaults and legacy compatibility

NoxTLS ships with a secure-by-default TLS 1.2 policy (TLS 1.2, DTLS 1.2 and the TLS 1.2 path of the unified connection API):

- Only forward-secret AEAD suites are offered and negotiated: ECDHE-ECDSA (AES-GCM, ChaCha20-Poly1305, AES-CCM, AES-CCM_8), ECDHE-RSA (AES-GCM, ChaCha20-Poly1305) and DHE-RSA (AES-GCM, ChaCha20-Poly1305, AES-CCM, AES-CCM_8).
- CBC-mode, static-RSA key exchange and 3DES suites are never negotiated, even when an application allowlist names them; a client offering only such suites gets `handshake_failure`.
- No SHA-1 signatures: the client does not offer rsa_pkcs1_sha1 / ecdsa_sha1 and rejects a ServerKeyExchange signed with them (`illegal_parameter`); the server never signs with SHA-1. A client that sends no signature_algorithms extension (RFC 5246 implicit SHA-1 default) now gets `handshake_failure`.

If you must interoperate with older endpoints, opt in explicitly (each switch independently):

```bash
cmake -S noxtls -B noxtls/build-legacy \
  -DNOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES=ON \
  -DNOXTLS_CFG_TLS12_ENABLE_SHA1_SIGNATURES=ON
cmake --build noxtls/build-legacy
```

`NOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES` enables every CBC-mode suite (AES-CBC, ARIA-CBC, 3DES; 3DES also needs `NOXTLS_FEATURE_DES=1`) and every static-RSA key exchange suite (including `TLS_RSA_WITH_AES_*_GCM_*` / `*_CCM*`). `NOXTLS_CFG_TLS12_ENABLE_SHA1_SIGNATURES` enables rsa_pkcs1_sha1 (0x0201) and ecdsa_sha1 (0x0203) in both directions, including the server's SHA-1 signature for a client without signature_algorithms (needs `NOXTLS_FEATURE_SHA1=1`). With both on, TLS 1.2 behaves as in 0.3.15.

For custom/non-CMake builds, set `NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES=1` and/or `NOXTLS_TLS12_ENABLE_SHA1_SIGNATURES=1` in `noxtls_config.h` (or via compiler define).

TLS 1.0 / 1.1 (`NOXTLS_CFG_FEATURE_TLS10` / `NOXTLS_CFG_FEATURE_TLS11`) only have CBC suites and MD5/SHA-1 signatures; connections that negotiate those versions keep them regardless of the two switches, and enabling them does not weaken TLS 1.2 connections.

Use this only when compatibility requirements justify the additional risk surface.

## Configuration header (optional)

Some projects use a single configuration header (e.g. `noxtls_config.h`) that the build system generates or that you maintain. In that header you can:

- Define or undef feature macros.
- Set default buffer sizes or limits.
- Redirect allocation or logging to your platform.

Include this header first (e.g. via a global `-include` or as the first include in a common internal header) so all compilation units see the same configuration.

The library uses:

- `noxtls_config.h` for feature/profile selection
- `noxtls_check_config.h` for dependency validation (`#error` on invalid combinations)

### Host I/O and MISRA-oriented settings

| Setting | Default | Effect |
|---|---|---|
| `NOXTLS_HAVE_FILE_IO` (`noxtls_config.h`, ESP-IDF/Zephyr Kconfig) | `1` | `0` builds the library without its stdio file helpers. The file-load APIs return `NOXTLS_RETURN_FAILED`, and certificates and keys must be parsed from memory. |
| `NOXTLS_DEBUG_PRINTF_STDIO` (CMake option) | `OFF` | `ON` compiles the stdio/`stdarg` `noxtls_debug_printf()` backend. When `OFF`, debug printing is a no-op. |
| `NOXTLS_USE_STATIC_BUFFERS` (`noxtls_config.h`) | `0` | `1` routes all allocation to a static pool, and the allocator no longer includes `<stdlib.h>`. |
| `NOXTLS_HMAC_SHA256_SHARED_STATE`, `NOXTLS_ECC_SHARED_SCRATCH` (CMake / `noxtls_config.h`) | `OFF` / `0` | Shared fixed storage that callers must serialize. See [Memory usage](./memory-usage.md#concurrent-crypto-scratch-storage). |

See [MISRA C:2025](./misra-c.md) for the recommended settings for safety-oriented targets.

### Built-in profiles

- `minimal_tls_client`: TLS client-focused footprint (no legacy hashes, no RSA cert generation)
- `tls_server_pki`: full TLS server PKI baseline
- `crypto_only`: crypto primitives only (TLS/X.509 disabled)
- `fips_like_profile`: conservative modern set (legacy primitives disabled)
- `cnsa2_tls13` requires the CNSA 2.0 TLS profile for TLS 1.3 and optional DTLS 1.3. See [CNSA 2.0 integration](./cnsa2-integration.md).

### Side-channel profiles

- `performance`: preserves legacy comparison behavior and the T-table software AES (fastest, least hardened)
- `balanced`: constant-time secret comparisons for protocol verification paths and the table-free constant-time software AES core
- `constant_time_strict`: balanced plus constant-time GHASH (`NOXTLS_GCM_TABLE_BITS=0`) and constant-time S-box access in ARIA, Camellia and RC4

#### Side-channel profile details

| Profile | Intended use | Security posture | Performance impact |
| --- | --- | --- | --- |
| `performance` | Lab/dev benchmarks, compatibility/perf investigations | Lowest hardening; T-table AES and table GHASH leak through data caches | Lowest overhead |
| `balanced` | General production default | Constant-time comparisons; table-free constant-time software AES | Software AES about 10x slower than T-tables for encryption, about 2x for decryption |
| `constant_time_strict` | High-assurance or hostile/shared compute environments | `balanced` plus constant-time GHASH and constant-time legacy-cipher S-boxes | GHASH about 8x slower; ARIA/Camellia/RC4 about 100x slower |

#### Software AES core

`NOXTLS_AES_CONSTANT_TIME` selects the software AES block core (hardware
backends such as ports, AES-NI or ARMv8 are used first when compiled in):

- `1` (default except in the `performance` profile): table-free core. SubBytes
  is the bitsliced Boyar-Peralta circuit and MixColumns uses masked packed
  arithmetic, so no memory address or branch depends on the key or the data.
  It needs no T-tables (about 5 KB less flash). Measured on Apple M-series at
  -O2: AES-128 encrypt about 390 ns per block (41 MB/s) against 52 ns for the
  T-table core; decrypt about 515 ns against 264 ns.
- `0`: T-table core (`NOXTLS_AES_ROM_TABLES` and `NOXTLS_AES_COMPACT_TABLES`
  apply). Not cache-timing safe.

Key expansion is constant-time in both settings. After every block the dead
stack frame of the block core is overwritten (`NOXTLS_AES_STACK_BURN`,
default 1), because compilers spill the round state there and a stale
pre-final-round state yields the AES-128 key.

Configuration examples:

```bash
# Fastest profile (not recommended for exposed production deployments)
cmake -S noxtls -B noxtls/build-perf \
  -DNOXTLS_SIDECHANNEL_PROFILE=performance

# Recommended baseline for most deployments
cmake -S noxtls -B noxtls/build-balanced \
  -DNOXTLS_SIDECHANNEL_PROFILE=balanced

# Strongest hardening profile
cmake -S noxtls -B noxtls/build-ct-strict \
  -DNOXTLS_SIDECHANNEL_PROFILE=constant_time_strict
```

`noxtls_check_config.h` enforces profile constraints at compile time. For example:

- `NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE` requires `NOXTLS_CT_COMPARE=0`
- `NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT` requires `NOXTLS_CT_COMPARE=1`,
  `NOXTLS_AES_CONSTANT_TIME=1` and `NOXTLS_GCM_TABLE_BITS=0`

If these constraints are violated, the build fails with `#error` so invalid combinations do not ship.

## Post-quantum configuration

Enable PQC support:

```bash
cmake -S noxtls -B noxtls/build-pqc \
  -DNOXTLS_CFG_FEATURE_ML_KEM=ON \
  -DNOXTLS_CFG_FEATURE_ML_DSA=ON
cmake --build noxtls/build-pqc
```

Optional strict vector-conformance mode:

```bash
python -I noxtls/ut/pq/tools/fetch_official_vectors.py --dest noxtls/build-pq-vectors
cmake -S noxtls -B noxtls/build-pqc-strict \
  -DBUILD_TESTS=ON \
  -DBUILD_APPLICATIONS=OFF \
  -DNOXTLS_CFG_FEATURE_ML_KEM=ON \
  -DNOXTLS_CFG_FEATURE_ML_DSA=ON \
  -DNOXTLS_CFG_PQC_STRICT_OFFICIAL_VECTORS=ON \
  -DNOXTLS_PQ_OFFICIAL_VECTOR_DIR="$PWD/noxtls/build-pq-vectors"
cmake --build noxtls/build-pqc-strict
ctest --test-dir noxtls/build-pqc-strict -L official --output-on-failure
```

PQC references:

- [ML-KEM API](/docs/api/mlkem)
- [ML-DSA API](/docs/api/mldsa)
- [TLS 1.3 PQC](/docs/api/tls13_pqc)

## Next steps

- See the **Porting Guide** for bringing NoxTLS to a new platform.
- See **Getting Started** for a minimal build and **Crypto API** for the public API.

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
| `NOXTLS_CFG_FEATURE_AES_ACCEL_NI` | Enable AES-NI / PCLMULQDQ / SHA-NI / AVX2 acceleration paths on x86/x64 targets | `OFF` |
| `NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE` | Enable ARMv8 Crypto Extensions (AES CE) block backend on Apple Silicon and AArch64 (Cortex-A53+) targets | `OFF` |
| `NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL` | Enable ESP32-S31 hardware AES, SHA-256/384/512, ECC, ECDSA, and RSA/MPI PKA ports | `OFF` |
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
- `cnsa2_tls13` (`NOXTLS_PROFILE_CNSA2_TLS13`, also available in ESP-IDF and Zephyr Kconfig): requires the CNSA 2.0 TLS profile for TLS 1.3 and optional DTLS 1.3. See [CNSA 2.0 integration](./cnsa2-integration.md).

### Side-channel profiles

- `performance`: disables constant-time comparisons (`NOXTLS_CT_COMPARE=0`), legacy cipher S-box scans (`NOXTLS_LEGACY_CIPHER_CONSTANT_TIME=0`), and ECC coordinate randomization (`NOXTLS_ECC_RANDOMIZE_COORDINATES=0`).
- `balanced` *(default)*: enables constant-time secret comparisons, constant-time legacy cipher S-box scans, and ECC coordinate randomization.
- `constant_time_strict`: compile-time-enforced `NOXTLS_CT_COMPARE=1`, `NOXTLS_ECC_RANDOMIZE_COORDINATES=1`, and `NOXTLS_LEGACY_CIPHER_CONSTANT_TIME=1`.

#### Side-channel profile details

| Profile | Intended use | Security posture | Performance impact |
| --- | --- | --- | --- |
| `performance` | Lab/dev benchmarks, compatibility/perf investigations | Lowest hardening; non-CT comparisons, no ECC coordinate randomization | Lowest overhead |
| `balanced` | General production default | Constant-time comparisons, ECC coordinate randomization, CT legacy cipher scans; table AES and 4-bit GHASH default | Minimal overhead on modern suites |
| `constant_time_strict` | High-assurance or hostile/shared compute environments | Compile-time enforced CT comparisons, ECC coordinate randomization, and CT legacy S-boxes; pair with `-DNOXTLS_AES_CONSTANT_TIME=1 -DNOXTLS_GCM_TABLE_BITS=0` for table-free software AES/GHASH | ARIA/Camellia/RC4 ~100x slower; adding CT AES/GHASH adds ~2–10x on pure-SW AES/GHASH |

#### Software AES & GHASH cores

In **0.5.50**, table-based software AES (`NOXTLS_AES_CONSTANT_TIME=0`) and 4-bit byte-step GHASH (`NOXTLS_GCM_TABLE_BITS=4`, `NOXTLS_GCM_TABLE_BYTE_STEP=1`) are the defaults under every side-channel profile. Both table-free constant-time software cores are explicit opt-in macros:

- `NOXTLS_AES_CONSTANT_TIME`:
  - `0` *(default)*: T-table core (`NOXTLS_AES_ROM_TABLES` and `NOXTLS_AES_COMPACT_TABLES` apply; `NOXTLS_AES_ASM=1` selects the Thumb-2 assembly core on Armv7-M / Armv8-M Mainline). Not cache-timing safe on shared caches.
  - `1` *(explicit opt-in)*: table-free constant-time software core. SubBytes uses the bitsliced Boyar-Peralta circuit and MixColumns uses masked packed arithmetic, so no memory address or branch depends on the key or data (including key expansion), saving ~5 KB of tables.
- `NOXTLS_GCM_TABLE_BITS`:
  - `4` *(default)*: Shoup 4-bit table on the stack (wiped on return; reentrant). With `NOXTLS_GCM_TABLE_BYTE_STEP=1` (default), keeps a second 16-entry table (+256 B, 512 B total) for ~2x faster GHASH.
  - `0` *(explicit opt-in)*: table-free constant-time bit-serial GHASH (16 B state, ~8x slower).

Hardware block backends (platform ports, AES-NI, ARMv8 AES CE) are dispatched first when compiled in. In software-only builds (`NOXTLS_AES_SOFTWARE_ONLY` derived internally), dead stack frames are wiped once per multi-block call via `NOXTLS_AES_STACK_BURN` (default `1`).

Configuration examples:

```bash
# Fastest profile (not recommended for exposed production deployments)
cmake -S noxtls -B noxtls/build-perf \
  -DNOXTLS_SIDECHANNEL_PROFILE=performance

# Recommended baseline for most deployments
cmake -S noxtls -B noxtls/build-balanced \
  -DNOXTLS_SIDECHANNEL_PROFILE=balanced

# Strongest software constant-time hardening (table-free AES + GHASH)
cmake -S noxtls -B noxtls/build-ct-strict \
  -DNOXTLS_SIDECHANNEL_PROFILE=constant_time_strict \
  -DCMAKE_C_FLAGS="-DNOXTLS_AES_CONSTANT_TIME=1 -DNOXTLS_GCM_TABLE_BITS=0"
```

`noxtls_check_config.h` enforces profile constraints at compile time:

- `NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE` requires `NOXTLS_CT_COMPARE=0`
- `NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT` requires `NOXTLS_CT_COMPARE=1` and `NOXTLS_ECC_RANDOMIZE_COORDINATES=1`

If these constraints are violated, the build fails with `#error` so invalid combinations do not ship.

## Performance & architecture knobs (0.5.50)

NoxTLS 0.5.50 exposes compile-time knobs in `noxtls_config.h` (and generated ESP-IDF / Zephyr Kconfig) to control assembly cores, table sizes, and hardware dispatch:

### Symmetric, hash & AEAD knobs

| Macro | Default | Description |
|---|---|---|
| `NOXTLS_AES_ASM` | `1` | Enables Thumb-2 assembly AES encryption and decryption cores on little-endian Armv7-M / Armv8-M Mainline (GCC/Clang) when `NOXTLS_AES_CONSTANT_TIME=0`. Uses `Te0`/`Td0` only (2 KB tables). |
| `NOXTLS_AES_ROM_TABLES` | `0` (Arm Thumb-2) / `1` (elsewhere) | `1` stores AES T-tables in flash/ROM; `0` builds them in RAM on first use (faster on Cortex-M where flash data reads wait-state). Set `1` on RAM-constrained Cortex-M parts. |
| `NOXTLS_AES_COMPACT_TABLES` | `0` | `1` keeps only `Te0` (1 KB) and derives `Te1..Te3` by rotation at lookup time. |
| `NOXTLS_GCM_TABLE_BYTE_STEP` | `1` | With `NOXTLS_GCM_TABLE_BITS=4`, keeps a second 16-entry GHASH table (512 B total on stack) to process full bytes per step (~2x faster GHASH). Set `0` for a single 256 B table. |
| `NOXTLS_SHA256_ASM` | `1` | Enables Thumb-2 assembly SHA-256 compressor on Armv7-M / Armv8-M Mainline (GCC/Clang). **Alignment note:** on targets with `CCR.UNALIGN_TRP=1`, set `0` or ensure 4-byte-aligned input buffers. |
| `NOXTLS_SHA512_ASM` | `1` | Enables Thumb-2 assembly SHA-512/SHA-384 compressor (712-byte stack frame, wiped on exit) on Armv7-M / Armv8-M Mainline (GCC/Clang). |
| `NOXTLS_SHA512_WORDS32` | `1` (32-bit) / `0` (64-bit) | Computes SHA-512 sigma functions on 32-bit halves on 32-bit targets (such as RV32 and Cortex-M0+). |
| `NOXTLS_SHA3_KECCAK_ASM` | `1` | Enables hand-scheduled Thumb-2 assembly Keccak-f[1600] permutation on Armv7-M / Armv8-M Mainline (GCC/Clang). |
| `NOXTLS_SHA3_KECCAK_32BIT` | `1` (32-bit) / `0` (64-bit) | Selects bit-interleaved 32-bit Keccak-f[1600] C permutation on 32-bit targets without Thumb-2 ASM (e.g., RV32 / ESP32-S31). |
| `NOXTLS_CHACHA20_ASM` | `1` | Enables Thumb-2 delayed-rotate ChaCha20 core on Armv7-M / Armv8-M Mainline (GCC/Clang). ARMv7-A NEON (Cortex-A9) and x86_64 AVX2/SSSE3 paths are selected automatically by compiler ISA macros. |
| `NOXTLS_POLY1305_ASM` | `1` | Enables Thumb-2 `UMAAL` Poly1305 core on Armv7E-M / Armv8-M Mainline DSP targets (GCC/Clang). |

### Public-key & post-quantum knobs

| Macro | Default | Description |
|---|---|---|
| `NOXTLS_ECC_P256_FAST` | `1` | Dedicated 32-bit limb secp256r1 arithmetic with constant-time Booth windows, generator comb table, and wNAF-7/Meloni co-Z verification. |
| `NOXTLS_ECC_P256_COMB_WIDTH` | `5` | Generator comb width for P-256 (`4`, `5`, or `6`; width `5` uses 1,984 B `.rodata`). |
| `NOXTLS_ECC_P256_ASM` | `1` | Enables Thumb-2 carry-chain and fused `UMAAL` Montgomery kernels for P-256 on Armv7-M / Armv8-M Mainline. |
| `NOXTLS_ECC_P384_FAST` | `1` | Dedicated 32-bit limb secp384r1 arithmetic with generator comb table and wNAF-6/Meloni co-Z verification. |
| `NOXTLS_ECC_P384_COMB_WIDTH` | `6` | Generator comb width for P-384 (`6` = 6,048 B `.rodata`, `4` = 1,440 B). |
| `NOXTLS_ECC_P384_ASM` | `1` | Enables Thumb-2 carry-chain and fused `UMAAL` Montgomery kernels for P-384 on Armv7-M / Armv8-M Mainline. |
| `NOXTLS_BN_UMAAL` | `1` (Arm DSP) / `0` | Enables 4-row tiled Thumb-2 `UMAAL` Montgomery multiplication, squaring, and reduction kernels in `noxtls_bignum.c` for RSA/DH. |
| `NOXTLS_MLKEM_ARM_DSP_ASM` | `1` (Arm DSP) / `0` | Enables packed 2×16-bit Thumb-2 DSP NTT, inverse NTT, basemul, reduce, and tomont kernels in ML-KEM. |
| `NOXTLS_MLDSA_SIGN_CACHE` | `0` | Signing workspace cache level when `ws == NULL` (auto-falls back on OOM): `0` = minimum RAM (7–11 KB), `1` = cache expanded matrix `A` (27–76 KB), `2` = also cache `NTT(s1)/NTT(s2)/NTT(t0)` (40–99 KB). |

### Hardware accelerator & port dispatch knobs

| Macro | Default | Description |
|---|---|---|
| `NOXTLS_PORT_AES_MODE_ACCEL` | Auto-derived | Enables multi-block mode port hooks (`noxtls_aes_mode_accel_port()`, `noxtls_aes_ccm_*_accel_port()`) used by ESP-IDF, ESP32-S31, nRF54, EFR32xG2x, STM32WB, and CC13xx ports. |
| `NOXTLS_PORT_SHA512_ACCEL` | Auto-derived | Enables hardware SHA-384/SHA-512 block port hook (`noxtls_sha512_blocks_accel_port()`) used by ESP-IDF, ESP32-S31, nRF54, EFR32xG2x, and CC13xx ports. |
| `NOXTLS_NRF52840_CC310_ECC` | `0` | Enables the clean-room Nordic CryptoCell CC310 PKA backend (RSA-2048 `MOD_EXP`; on Cortex-M4 DSP builds with `NOXTLS_ECC_P256_FAST && NOXTLS_ECC_P256_ASM`, P-256 is smart-dispatched to the faster UMAAL SW kernel). Also exposed in Zephyr Kconfig. |
| `NOXTLS_ESP32S31_NO_AUTO_BN_REGISTER` | Undefined | Define to suppress automatic `__attribute__((constructor))` registration of ESP32-S31 HW RSA/MPI `MOD_EXP` (call `noxtls_esp32s31_bn_register()` manually instead). |
| `NOXTLS_ESP32S31_ECDSA_RANDOMIZED` | `0` | `1` selects ESP32-S31 hardware TRNG nonces for ECDSA signing instead of the engine's deterministic RFC 6979-style nonce. |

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

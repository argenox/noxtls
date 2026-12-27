---
title: Configuration Reference
description: "Every NoxTLS build option with its default: CMake options, feature gates, profiles, side-channel profiles, TLS 1.2 legacy switches, post-quantum features and hardware backends."
---

# Configuration reference

NoxTLS is configured at build time. You turn features on and off, and the build compiles only the sources those features need. This page lists every option of the standalone CMake build with its default in 0.4.0.

For a step-by-step recipe that reduces flash and RAM, see [Footprint tuning](./guides/footprint-tuning.md).

## How configuration works

There are two layers.

1. CMake cache variables named `NOXTLS_CFG_*` decide which source files are compiled. Each one also sets a preprocessor macro: `NOXTLS_CFG_FEATURE_X=ON` defines `NOXTLS_FEATURE_X=1`, and `OFF` defines `NOXTLS_FEATURE_X=0`.
2. `noxtls_config.h` gives every macro a default under `#ifndef`, so a build without CMake works with the same names. `noxtls_check_config.h` then stops the build with `#error` when a feature is enabled without something it depends on.

Set options on the command line when you configure:

```bash
cmake -S . -B build -DNOXTLS_PROFILE=minimal_tls_client -DBUILD_TESTS=OFF -DBUILD_APPLICATIONS=OFF
cmake --build build
```

All commands on this page run from the repository root. Run `cmake -L build` to list the cached values of an existing build directory.

In a build without CMake, define the `NOXTLS_FEATURE_*` macros yourself in your copy of `noxtls_config.h` or with `-D` on the compiler command line. Use the same definitions for every translation unit. For Zephyr and ESP-IDF, the same options are `CONFIG_NOXTLS_*` Kconfig symbols.

To keep your own `noxtls_config.h` outside the NoxTLS tree, set `NOXTLS_EXTERNAL_CONFIG_INCLUDE_DIR` to the directory that holds it. That directory is placed first on the include path.

## Build options

| Option | Default | Effect |
|---|---|---|
| `BUILD_TESTS` | `ON` | Build the unit and integration tests under `ut/` |
| `BUILD_APPLICATIONS` | `ON` | Build the sample programs under `applications/` |
| `BUILD_SHARED_LIBS` | `OFF` | Build shared libraries in place of static libraries |
| `WARNINGS_AS_ERRORS` | `OFF` | Add `-Werror` on GCC and Clang |
| `NOXTLS_PROFILE` | `default` | Feature profile. See [Profiles](#profiles). |
| `NOXTLS_SIDECHANNEL_PROFILE` | `balanced` | Side-channel hardening profile. See [Side-channel profiles](#side-channel-profiles). |
| `NOXTLS_OMIT_UT_SOURCES` | `OFF` | Leave out sources that exist only for unit tests and debugging, such as the AES debug print helpers |
| `NOXTLS_CONFIG_STATIC_MEMORY` | `OFF` | Size all memory at build time with no heap. See [Static memory](./static-memory.md). |
| `NOXTLS_STATIC_MEMORY_PROFILE` | empty | Path of a static-memory profile header, relative to the include path |
| `NOXTLS_STATIC_CONNECTION_POOL_COUNT` | `0` | Static memory: number of library-owned connection blocks |
| `NOXTLS_EXTERNAL_CONFIG_INCLUDE_DIR` | empty | Directory that provides your own `noxtls_config.h` |
| `NOXTLS_APPLICATIONS_BINARY_DIR` | `binary/` | Output directory for the sample programs. On macOS with a single architecture selected it is `binary-<arch>/`. |
| `NOXTLS_BUILD_MACOS_APPLICATION_SLICES` | `OFF` | macOS only: build the samples for `arm64` and `x86_64` with the target `noxtls_macos_application_slices` |
| `NOXTLS_BUILD_SIZE_BENCHMARKS` | `OFF` | Build the cross-compiled size benchmark image. See [Footprint tuning](./guides/footprint-tuning.md#measure-flash-with-the-size-benchmark). |
| `NOXTLS_SIZE_PROFILE` | `crypto_only` | Feature set of the size benchmark: `crypto_only`, `tls12_only`, `tls13_only`, `tls12_tls13`, `full_quantum`, `pq_baseline`, `pq_ml_kem`, `pq_ml_dsa`, `pq_slh_dsa`, `pq_falcon`, `pq_lms_hss`, `pq_xmss`. Used only with `NOXTLS_BUILD_SIZE_BENCHMARKS=ON`. |
| `NOXTLS_BENCH_OPT_LEVEL` | `O3` | Optimization level of the size benchmark: `O0`, `O1`, `O3` or `Os` |
| `NOXTLS_BUILD_REGRESSION_TESTS` | `OFF` | Build the focused regression tests under `tests/regression` |
| `BUILD_BOGO_SHIM` | `OFF` | Build the BoringSSL BoGo shim when its sources are present |

`BUILD_TESTS` and `BUILD_APPLICATIONS` are both on by default. Turn them off for a library-only build:

```bash
cmake -S . -B build -DBUILD_TESTS=OFF -DBUILD_APPLICATIONS=OFF
cmake --build build
```

Four more test switches build one focused test directory each and default to `OFF`: `NOXTLS_BUILD_SERVER_NAME_ACK_TESTS`, `NOXTLS_BUILD_X509_CHAIN_MEMORY_TESTS`, `NOXTLS_BUILD_DTLS13_RECOVERY_TESTS` and `NOXTLS_BUILD_TLS13_PEER_CERT_TESTS`.

## Profiles

`NOXTLS_PROFILE` applies a preset on top of the defaults. A profile forces the features in its row. Features it does not mention keep their default or the value you pass with `-D`.

| Profile | Purpose | Turned off | Notes |
|---|---|---|---|
| `default` | Full build | nothing | The defaults in the tables below |
| `minimal_tls_client` | Smallest TLS client | MD4, MD5, SHA-1, SHA-384, SHA-512, SHA-3, RIPEMD-160, BLAKE2, ARIA, Camellia, ChaCha20-Poly1305, DES, RC4, AES-XTS, AES-CCM, RSA, DH, Ed25519, Ed448, DSA, X448, DTLS, all post-quantum algorithms | ECDSA stays on for server authentication. TLS 1.2 and TLS 1.3 stay on. The profile macro also selects the client role only (`NOXTLS_FEATURE_TLS_SERVER=0`), no stdio file helpers (`NOXTLS_HAVE_FILE_IO=0`) and no certificate failure strings (`NOXTLS_X509_FAIL_INFO=0`), unless you define those macros yourself. |
| `tls_server_pki` | TLS server with a full PKI | MD4, MD5, SHA-1, SHA-3, RIPEMD-160, BLAKE2, ARIA, Camellia, DES, RC4, AES-XTS, AES-CCM, DH, all post-quantum algorithms | Certificate writing is forced on |
| `crypto_only` | Primitives with no protocol code | TLS, TLS 1.2, TLS 1.3, DTLS, X.509, certificate writing, all post-quantum algorithms | |
| `fips_like_profile` | Conservative algorithm set | MD4, MD5, SHA-1, SHA-3, RIPEMD-160, BLAKE2, ARIA, Camellia, ChaCha20-Poly1305, DES, RC4, AES-XTS, AES-CCM, DH, X25519, X448, Ed25519, DTLS, all post-quantum algorithms | This is an algorithm selection. It is not a FIPS 140 validation. |
| `cnsa2_tls13` | CNSA 2.0 TLS 1.3 | TLS 1.0, TLS 1.1, TLS 1.2, SHA-1, MD4, MD5, SLH-DSA, Falcon, DTLS EC-JPAKE | Forces on TLS, TLS 1.3, X.509, PKC, ML-KEM, ML-DSA, AES-256, AES-GCM, SHA-384 and SHA-3. See [CNSA 2.0 integration](./cnsa2-integration.md). |

In the CMake build a profile overrides a conflicting `-DNOXTLS_CFG_FEATURE_*` for the features in its row. To re-enable one of them, start from `default` and turn features off individually.

Each profile also defines a macro (`NOXTLS_PROFILE_MINIMAL_TLS_CLIENT`, `NOXTLS_PROFILE_TLS_SERVER_PKI`, `NOXTLS_PROFILE_CRYPTO_ONLY`, `NOXTLS_PROFILE_FIPS_LIKE`, `NOXTLS_PROFILE_CNSA2_TLS13`). In a build without CMake, define exactly one of them and `noxtls_config.h` supplies the matching defaults for every feature macro you have not defined yourself.

## Feature options

Each option below is a CMake variable. The matching macro has the same name without `_CFG`, except where the row says otherwise.

### Protocols and modules

| Option | Default | Enables |
|---|---|---|
| `NOXTLS_CFG_FEATURE_TLS` | `ON` | TLS protocol code (`noxtls_tls`) |
| `NOXTLS_CFG_FEATURE_TLS13` | `ON` | TLS 1.3 |
| `NOXTLS_CFG_FEATURE_TLS12` | `ON` | TLS 1.2 |
| `NOXTLS_CFG_FEATURE_TLS11` | `OFF` | TLS 1.1 (legacy, CBC suites only) |
| `NOXTLS_CFG_FEATURE_TLS10` | `OFF` | TLS 1.0 (legacy, CBC suites only) |
| `NOXTLS_CFG_FEATURE_DTLS` | `ON` | DTLS 1.2 and DTLS 1.3 on top of the enabled TLS versions |
| `NOXTLS_CFG_FEATURE_CERT` | `ON` | X.509 parsing and verification (`noxtls_cert`) |
| `NOXTLS_CFG_HAVE_CERT_WRITE` | `ON` | Certificate and CSR generation. Turn off on parse-only devices. |
| `NOXTLS_CFG_FEATURE_PKC` | `ON` | Public-key cryptography (`noxtls_pkc`) |
| `NOXTLS_CFG_FEATURE_ENCRYPTION` | `ON` | Symmetric ciphers (`noxtls_encryption`) |
| `NOXTLS_CFG_FEATURE_HASH` | `ON` | Message digests (`noxtls_hash`) |
| `NOXTLS_CFG_FEATURE_HMAC` | `ON` | HMAC. Follows `NOXTLS_CFG_FEATURE_HASH` unless set. |
| `NOXTLS_CFG_FEATURE_HKDF` | `${NOXTLS_CFG_FEATURE_HASH}` | HKDF. Follows `NOXTLS_CFG_FEATURE_HMAC` unless set. |
| `NOXTLS_CFG_FEATURE_PBKDF2` | `OFF` | PBKDF2. Needs HMAC. |
| `NOXTLS_CFG_FEATURE_DRBG` | `ON` | CTR-DRBG (`noxtls_drbg`) |

The TLS client and server roles are separate macros with no CMake option: `NOXTLS_FEATURE_TLS_CLIENT` and `NOXTLS_FEATURE_TLS_SERVER`, both `1` by default. Set one to `0` to compile that role out. Record and handshake buffer sizes (`NOXTLS_TLS_MAX_RECORD_SIZE`, `NOXTLS_TLS_MAX_HANDSHAKE_SIZE`) and the session cache sizes are in the [RAM tuning reference](./memory-usage.md#ram-tuning-reference).

### Hashes

| Option | Default | Enables |
|---|---|---|
| `NOXTLS_CFG_FEATURE_SHA256` | `ON` | SHA-256 |
| `NOXTLS_CFG_FEATURE_SHA224` | `ON` | SHA-224 |
| `NOXTLS_CFG_FEATURE_SHA384` | `ON` | SHA-384 |
| `NOXTLS_CFG_FEATURE_SHA512` | `ON` | SHA-512 |
| `NOXTLS_CFG_FEATURE_SHA3` | `ON` | SHA-3 and SHAKE |
| `NOXTLS_CFG_FEATURE_BLAKE2` | `ON` | BLAKE2 |
| `NOXTLS_CFG_FEATURE_SHA1` | `ON` | SHA-1 (legacy) |
| `NOXTLS_CFG_FEATURE_MD5` | `ON` | MD5 (legacy) |
| `NOXTLS_CFG_FEATURE_MD4` | `OFF` | MD4 (legacy) |
| `NOXTLS_CFG_FEATURE_RIPEMD160` | `ON` | RIPEMD-160 |
| `NOXTLS_CFG_FEATURE_SHA256_CORTEXM7` | `OFF` | Software SHA-256 compressor tuned for Cortex-M7 (no peripheral involved) |
| `NOXTLS_CFG_SHA256_UNROLL_8` | `ON` | The 8-round unrolled portable SHA-256 compressor |

The macro for the last row is `NOXTLS_SHA256_UNROLL_8`.

### Symmetric ciphers

| Option | Default | Enables |
|---|---|---|
| `NOXTLS_CFG_FEATURE_AES` | `ON` | AES |
| `NOXTLS_CFG_FEATURE_AES_128` | `ON` | AES-128 keys |
| `NOXTLS_CFG_FEATURE_AES_192` | `ON` | AES-192 keys |
| `NOXTLS_CFG_FEATURE_AES_256` | `ON` | AES-256 keys |
| `NOXTLS_CFG_FEATURE_AES_GCM` | `ON` | AES-GCM |
| `NOXTLS_CFG_FEATURE_AES_CCM` | `ON` | AES-CCM |
| `NOXTLS_CFG_FEATURE_AES_CBC` | `ON` | AES-CBC |
| `NOXTLS_CFG_FEATURE_AES_CTR` | `ON` | AES-CTR |
| `NOXTLS_CFG_FEATURE_AES_ECB` | `ON` | AES-ECB |
| `NOXTLS_CFG_FEATURE_AES_CFB` | `ON` | AES-CFB |
| `NOXTLS_CFG_FEATURE_AES_OFB` | `ON` | AES-OFB |
| `NOXTLS_CFG_FEATURE_AES_XTS` | `ON` | AES-XTS |
| `NOXTLS_CFG_FEATURE_AES_CMAC` | `ON` | AES-CMAC |
| `NOXTLS_CFG_FEATURE_CHACHA20_POLY1305` | `ON` | ChaCha20-Poly1305 |
| `NOXTLS_CFG_FEATURE_ARIA` | `ON` | ARIA |
| `NOXTLS_CFG_FEATURE_CAMELLIA` | `ON` | Camellia |
| `NOXTLS_CFG_FEATURE_DES` | `ON` | DES and 3DES (legacy) |
| `NOXTLS_CFG_FEATURE_RC4` | `ON` | RC4 (legacy) |

### Public-key algorithms

| Option | Default | Enables |
|---|---|---|
| `NOXTLS_CFG_FEATURE_BIGNUM` | `ON` | Big-number arithmetic |
| `NOXTLS_CFG_FEATURE_RSA` | `ON` | RSA |
| `NOXTLS_CFG_FEATURE_ECC` | `ON` | Elliptic-curve arithmetic |
| `NOXTLS_CFG_FEATURE_ECDSA` | `ON` | ECDSA |
| `NOXTLS_CFG_FEATURE_ECDH` | `ON` | ECDH |
| `NOXTLS_CFG_FEATURE_X25519` | `ON` | X25519 |
| `NOXTLS_CFG_FEATURE_X448` | `ON` | X448 |
| `NOXTLS_CFG_FEATURE_ED25519` | `ON` | Ed25519 |
| `NOXTLS_CFG_FEATURE_ED448` | `OFF` | Ed448 |
| `NOXTLS_CFG_ED25519_FIELD_MATH` | `OFF` | Compile the big-number sources for Ed25519 when `NOXTLS_CFG_FEATURE_BIGNUM` is off (legacy builds) |
| `NOXTLS_CFG_FEATURE_DH` | `ON` | Finite-field Diffie-Hellman |
| `NOXTLS_CFG_FEATURE_DSA` | `ON` | DSA |

Individual curves are switched with `NOXTLS_ECC_ENABLE_<curve>` macros. See the [RAM tuning reference](./memory-usage.md#ram-tuning-reference).

### Post-quantum algorithms

All post-quantum algorithms are off by default.

| Option | Default | Enables |
|---|---|---|
| `NOXTLS_CFG_FEATURE_ML_KEM` | `OFF` | ML-KEM (FIPS 203) and the TLS 1.3 ML-KEM and hybrid groups |
| `NOXTLS_CFG_FEATURE_ML_DSA` | `OFF` | ML-DSA (FIPS 204), including TLS 1.3 and X.509 signatures |
| `NOXTLS_CFG_FEATURE_SLH_DSA` | `OFF` | SLH-DSA (FIPS 205) |
| `NOXTLS_CFG_FEATURE_HQC` | `OFF` | HQC key encapsulation and the TLS 1.3 HQC groups on private-use codepoints. Needs PKC, SHA-3 and AES-256. |
| `NOXTLS_CFG_FEATURE_FALCON` | `OFF` | Falcon signatures |
| `NOXTLS_CFG_FEATURE_LMS_HSS` | `OFF` | LMS and HSS stateful hash-based signatures |
| `NOXTLS_CFG_FEATURE_XMSS` | `OFF` | XMSS stateful hash-based signatures |
| `NOXTLS_CFG_PQC_STRICT_OFFICIAL_VECTORS` | `OFF` | Fail the PQC tests when the official vector files are missing. Needs `BUILD_TESTS=ON`. |

Enable ML-KEM and ML-DSA:

```bash
cmake -S . -B build-pqc \
  -DNOXTLS_CFG_FEATURE_ML_KEM=ON \
  -DNOXTLS_CFG_FEATURE_ML_DSA=ON
cmake --build build-pqc
```

Run the tests against the official vector files:

```bash
python -I ut/pq/tools/fetch_official_vectors.py --dest build-pq-vectors
cmake -S . -B build-pqc-strict \
  -DBUILD_TESTS=ON \
  -DBUILD_APPLICATIONS=OFF \
  -DNOXTLS_CFG_FEATURE_ML_KEM=ON \
  -DNOXTLS_CFG_FEATURE_ML_DSA=ON \
  -DNOXTLS_CFG_PQC_STRICT_OFFICIAL_VECTORS=ON \
  -DNOXTLS_PQ_OFFICIAL_VECTOR_DIR="$PWD/build-pq-vectors"
cmake --build build-pqc-strict
ctest --test-dir build-pqc-strict -L official --output-on-failure
```

Background and API pages: [Post-quantum overview](./quantum-crypto.md), [ML-KEM](./api/mlkem.md), [ML-DSA](./api/mldsa.md), [SLH-DSA](./api/slhdsa.md), [HQC](./api/hqc.md), [LMS](./api/lms.md), [XMSS](./api/xmss.md), [TLS 1.3 PQC](./api/tls13_pqc.md).

### Password-authenticated key exchange

| Option | Default | Enables |
|---|---|---|
| `NOXTLS_CFG_FEATURE_SPAKE2P` | `OFF` | SPAKE2+. Needs PKC, ECC, SHA-256, HMAC, HKDF and DRBG. |
| `NOXTLS_CFG_FEATURE_SPAKE2P_RFC9383` | `ON` | The RFC 9383 SPAKE2+ profile. Takes effect only with `NOXTLS_CFG_FEATURE_SPAKE2P=ON`. |
| `NOXTLS_CFG_FEATURE_SPAKE2P_MATTER` | `OFF` | The Matter SPAKE2+ profile |
| `NOXTLS_CFG_FEATURE_MATTER_PASE` | `OFF` | Matter PASE. Needs SPAKE2+, the Matter profile and PBKDF2. |
| `NOXTLS_CFG_FEATURE_ECJPAKE` | `OFF` | EC-JPAKE. Needs PKC, ECC, SHA-256 and DRBG. |
| `NOXTLS_CFG_FEATURE_DTLS_ECJPAKE` | `OFF` | The DTLS 1.2 EC-JPAKE cipher suite. Needs EC-JPAKE, TLS 1.2, DTLS and AES-CCM. |

See [SPAKE2+](./spake2p.md) and [EC-JPAKE](./ecjpake.md).

### Hardware acceleration

Every backend is off by default. A build can select one hardware backend. CMake stops with an error when two are combined.

| Option | Default | Enables |
|---|---|---|
| `NOXTLS_CFG_FEATURE_AES_ACCEL_NI` | `OFF` | AES-NI block backend on x86 and x64 |
| `NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE` | `OFF` | ARMv8 AES block backend on Apple Silicon |
| `NOXTLS_CFG_FEATURE_STM32_HW_ACCEL` | `OFF` | Hardware AES and SHA-256 on STM32 F2, F4, F7, H7, L4, U3 and U5 (generic STM32 dispatch) |
| `NOXTLS_CFG_FEATURE_STM32_HW_AES_ONLY` | `OFF` | Require STM32 hardware AES and compile out the software AES fallback |
| `NOXTLS_CFG_FEATURE_STM32_HW_SHA256_ONLY` | `OFF` | Require STM32 hardware SHA-256 with no software fallback when the peripheral fails |
| `NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL` | `OFF` | STM32WB5x AES1, PKA and RNG. See [STM32WB accelerator](./stm32wb-accelerator.md). |
| `NOXTLS_CFG_FEATURE_NRF52_HW_ACCEL` | `OFF` | nRF52 ECB peripheral for AES-128 block encryption |
| `NOXTLS_CFG_FEATURE_NRF52_HW_AES_ONLY` | `OFF` | Require nRF52 hardware AES and disable the software AES fallback |
| `NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL` | `OFF` | nRF54L CRACEN backend: AES, SHA-2, P-256, Ed25519 verify and TRNG entropy |
| `NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL` | `OFF` | EFR32xG2x RADIOAES and Secure Engine. See [EFR32xG2x accelerator](./efr32xg2x-accelerator.md). |
| `NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL` | `OFF` | ESP32-S31 backend: AES, SHA-2 block hooks, ECC point multiply and ECDSA |
| `NOXTLS_CFG_FEATURE_CC13XX_HW_ACCEL` | `OFF` | Umbrella for all three CC13xx callback ports. See [CC13xx accelerator](./cc13xx-accelerator.md). |
| `NOXTLS_CFG_FEATURE_CC13XX_AES_ACCEL` | `OFF` | CC13xx AES engine callback port |
| `NOXTLS_CFG_FEATURE_CC13XX_P256_ACCEL` | `OFF` | CC13xx PKA P-256 callback port |
| `NOXTLS_CFG_FEATURE_CC13XX_X25519_ACCEL` | `OFF` | CC13xx X25519 callback port |
| `NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL` | `OFF` | NoxV AES, SHA and P-256 ports |
| `NOXTLS_CFG_FEATURE_NOXV_P256_ACCEL` | `ON` | NoxV P-256 port. Takes effect only with `NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL=ON`. Turn off for FPGA profiles with no P-256 peripheral. |
| `NOXTLS_CFG_FEATURE_NOXV_CCM_ACCEL` | `OFF` | NoxV bounded AES-CCM port. See [NoxV CCM acceleration](./noxv-ccm-acceleration.md). |
| `NOXTLS_CFG_FEATURE_ATECC608` | `OFF` | ATECC608B/C opaque ECDSA P-256 keys and ECDHE. See [ATECC608 secure element](./atecc608-secure-element.md). |
| `NOXTLS_CFG_FEATURE_ATECC608_ENTROPY` | `OFF` | ATECC608 RNG as the DRBG entropy source |
| `NOXTLS_CFG_ATECC608_NOXSENSOR` | `OFF` | Adapter to the NoxSensor ATECC608 driver |

`NOXTLS_CFG_FEATURE_NOXV_P256_ACCEL` is the only option here that defaults to `ON`. It has no effect until `NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL` is on.

AES-NI and ARMv8 AES are selected by the build, not detected at run time:

```bash
# x86 or x64 with AES-NI
cmake -S . -B build-aesni -DNOXTLS_CFG_FEATURE_AES_ACCEL_NI=ON
cmake --build build-aesni

# Apple Silicon with ARMv8 AES
cmake -S . -B build-apple-aes -DNOXTLS_CFG_FEATURE_AES_ACCEL_APPLE=ON
cmake --build build-apple-aes
```

## TLS 1.2 secure defaults and legacy compatibility

TLS 1.2, DTLS 1.2 and the TLS 1.2 path of the unified connection API have a restricted default policy:

- Only forward-secret AEAD suites are offered and negotiated: ECDHE-ECDSA (AES-GCM, ChaCha20-Poly1305, AES-CCM, AES-CCM_8), ECDHE-RSA (AES-GCM, ChaCha20-Poly1305) and DHE-RSA (AES-GCM, ChaCha20-Poly1305, AES-CCM, AES-CCM_8).
- CBC-mode suites, static-RSA key exchange and 3DES are never negotiated, even when an application allowlist names them. A client that offers only such suites gets `handshake_failure`.
- SHA-1 signatures are not offered, accepted or produced. The client rejects a ServerKeyExchange signed with SHA-1 (`illegal_parameter`). A client that sends no signature_algorithms extension gets `handshake_failure`.

Two switches restore the older behaviour. Each works independently.

| CMake option | Macro | Default | Enables |
|---|---|---|---|
| `NOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES` | `NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES` | `OFF` | Every CBC-mode suite (AES-CBC, ARIA-CBC, 3DES) and every static-RSA key exchange suite, including `TLS_RSA_WITH_AES_*_GCM_*` and the CCM variants. 3DES also needs `NOXTLS_FEATURE_DES=1`. |
| `NOXTLS_CFG_TLS12_ENABLE_SHA1_SIGNATURES` | `NOXTLS_TLS12_ENABLE_SHA1_SIGNATURES` | `OFF` | `rsa_pkcs1_sha1` (0x0201) and `ecdsa_sha1` (0x0203) in both directions, including the server signature for a client that sends no signature_algorithms. Needs `NOXTLS_FEATURE_SHA1=1`. |

```bash
cmake -S . -B build-legacy \
  -DNOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES=ON \
  -DNOXTLS_CFG_TLS12_ENABLE_SHA1_SIGNATURES=ON
cmake --build build-legacy
```

With both on, TLS 1.2 behaves as it did in 0.3.15. Turn them on only for a named peer that cannot be upgraded.

TLS 1.0 and TLS 1.1 (`NOXTLS_CFG_FEATURE_TLS10`, `NOXTLS_CFG_FEATURE_TLS11`) have only CBC suites and MD5 or SHA-1 signatures. Connections that negotiate those versions keep them regardless of the two switches. Enabling the old versions does not weaken TLS 1.2 connections.

## Side-channel profiles

`NOXTLS_SIDECHANNEL_PROFILE` selects how the software implementations treat secret-dependent timing.

| Profile | Secret comparisons (`NOXTLS_CT_COMPARE`) | Software AES (`NOXTLS_AES_CONSTANT_TIME`) | GHASH (`NOXTLS_GCM_TABLE_BITS`) | ARIA, Camellia, RC4 tables (`NOXTLS_LEGACY_CIPHER_CONSTANT_TIME`) |
|---|---|---|---|---|
| `performance` | `0`, regular compare | `0`, T-tables | `4`, 4-bit table | `0`, direct lookup |
| `balanced` (default) | `1`, constant time | `1`, table-free | `0`, table-free | `1`, whole-table scan |
| `constant_time_strict` | `1`, enforced | `1`, enforced | `0`, enforced | `1` |

`balanced` and `constant_time_strict` select the same defaults in 0.4.0. The difference is enforcement. In `balanced` you can override an individual macro with `-D`, for example `-DNOXTLS_GCM_TABLE_BITS=4` to get the faster table GHASH. In `constant_time_strict` the build fails with `#error` if `NOXTLS_CT_COMPARE`, `NOXTLS_AES_CONSTANT_TIME` or `NOXTLS_GCM_TABLE_BITS` is set to the table or non-constant-time variant. `performance` requires `NOXTLS_CT_COMPARE=0`.

Releases before 0.4.0 used the 4-bit GHASH table and direct legacy-cipher lookups in `balanced`. If you upgrade and AES-GCM throughput matters more than cache-timing resistance on your target, measure before and after.

Cost of the constant-time variants:

- Software AES: about 10 times slower than T-tables for encryption and about 2 times slower for decryption. Measured on Apple M-series at `-O2`: AES-128 encrypt about 390 ns per block against 52 ns, decrypt about 515 ns against 264 ns. The table-free core needs no T-tables, which saves about 5 KB of flash.
- GHASH: about 8 times slower than the 4-bit table.
- ARIA, Camellia and RC4: about 100 times slower.

Hardware AES backends (a port, AES-NI or ARMv8) are used before the software core when they are compiled in, so these costs apply to software-only builds.

In every profile:

- AES key expansion is constant-time.
- After every block the stack frame of the AES block core is overwritten (`NOXTLS_AES_STACK_BURN`, default `1`), because compilers spill round state there.
- DES and 3DES use branch-free bit handling and whole-table S-box scans.

Not covered by the profile: big-number and elliptic-curve code have their own hardening settings, and hardware accelerator ports inherit the timing behaviour of the hardware.

```bash
# Fastest. Use for benchmarks, not for devices that share a CPU with untrusted code.
cmake -S . -B build-perf -DNOXTLS_SIDECHANNEL_PROFILE=performance

# Default.
cmake -S . -B build-balanced -DNOXTLS_SIDECHANNEL_PROFILE=balanced

# Default hardening, with overrides rejected at compile time.
cmake -S . -B build-ct-strict -DNOXTLS_SIDECHANNEL_PROFILE=constant_time_strict
```

## Platform settings

These are set as CMake options where noted, and otherwise as macros in `noxtls_config.h` or with `-D`.

| Setting | Default | Effect |
|---|---|---|
| `NOXTLS_HAVE_TIME` (macro and CMake option) | `1` / `ON` | `0` skips certificate validity date checks on targets with no clock. See [Porting reference](./porting-guide.md#time). |
| `NOXTLS_HAVE_FILE_IO` (macro) | `1` | `0` builds the library without its stdio file helpers. File-load functions return `NOXTLS_RETURN_FAILED`, and certificates and keys are parsed from memory. |
| `NOXTLS_DEBUG_PRINTF_STDIO` (CMake option) | `OFF` | `ON` compiles the stdio backend of `noxtls_debug_printf()`. When `OFF`, debug printing is a no-op. |
| `NOXTLS_FEATURE_KEYLOG` (macro) | `0` | `1` compiles the SSLKEYLOGFILE writer for TLS 1.3. Debugging only. Needs `NOXTLS_HAVE_FILE_IO=1`. |
| `NOXTLS_USE_STATIC_BUFFERS` (macro) | `0` | `1` routes all allocation to a static pool. See [Memory usage](./memory-usage.md). |
| `NOXTLS_ECC_SHARED_SCRATCH` (macro and CMake option) | `0` / `OFF` | Shared fixed ECC scratch storage that callers must serialize. See [Memory usage](./memory-usage.md#concurrent-crypto-scratch-storage). |
| `NOXTLS_ECC_P256_FLASH_PRECOMPUTE` (macro and CMake option) | `1` / `ON` | Keep the P-256 generator table in flash |
| `NOXTLS_ECC_P256_LOW_RAM_VERIFY` (macro and CMake option) | `1` / `ON` | Low-RAM P-256 verification. Needs the flash table. |
| `NOXTLS_TLS13_PEER_CERTIFICATES` (macro and CMake option) | `1` / `ON` | `OFF` builds TLS 1.3 and DTLS 1.3 for PSK only, with no certificate-based peer authentication |
| `TLS13_PREFER_CHACHA` (CMake option) | `OFF` | Prefer ChaCha20-Poly1305 over AES-GCM in TLS 1.3 and DTLS 1.3 |

`NOXTLS_HMAC_SHA256_SHARED_STATE` is deprecated and has no effect. It is still accepted so that older configurations build.

Settings for safety-oriented targets are collected in [MISRA C:2025](./misra-c.md). Dependency rules enforced at compile time are listed in [Build configuration checks](./api/build_config.md).

## Related

- [Footprint tuning](./guides/footprint-tuning.md)
- [Porting reference](./porting-guide.md)
- [Security considerations](./security.md)

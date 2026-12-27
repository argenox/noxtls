---
sidebar_position: 3
title: Build Configuration Checks
description: "How noxtls_check_config.h rejects inconsistent NoxTLS feature flags at compile time, and what each group of checks requires."
---

# Build Configuration Checks

`noxtls_check_config.h` validates the feature flags of a build. It contains only preprocessor checks: an invalid combination stops the compilation with an `#error` that names the flag and what it requires. It defines no functions and no types.

## Header and build flags

`noxtls_common.h` includes `noxtls_check_config.h` after `noxtls_config.h`, so every library source file and every application file that includes a NoxTLS header runs the checks. You do not include it yourself.

The checks read the `NOXTLS_FEATURE_*` compile definitions. In a CMake build these come from the `NOXTLS_CFG_FEATURE_*` options (for example `-DNOXTLS_CFG_FEATURE_ED448=ON` defines `NOXTLS_FEATURE_ED448=1`). CMake repeats the most common dependency checks at configure time with `message(FATAL_ERROR ...)`, so most mistakes are reported before compilation starts. Builds that do not use CMake (ESP-IDF, Zephyr, or a hand-written `noxtls_config.h`) rely on the header.

## What it validates

Value checks: every `NOXTLS_FEATURE_*` flag, `NOXTLS_CT_COMPARE`, `NOXTLS_CNSA2_TLS13` and the TLS 1.2 legacy toggles must be `0` or `1`.

Dependency checks:

| Feature | Requires |
|---|---|
| `NOXTLS_FEATURE_HMAC` | `NOXTLS_FEATURE_HASH` |
| `NOXTLS_FEATURE_HKDF`, `NOXTLS_FEATURE_PBKDF2` | `NOXTLS_FEATURE_HMAC` |
| `NOXTLS_FEATURE_DRBG` | `NOXTLS_FEATURE_ENCRYPTION` and `NOXTLS_FEATURE_AES` |
| `NOXTLS_FEATURE_AES` | At least one `NOXTLS_FEATURE_AES_*` mode and at least one key size (`AES_128`, `AES_192`, `AES_256`) |
| AES mode, key-size and `NOXTLS_FEATURE_AES_ACCEL_*` flags | `NOXTLS_FEATURE_AES` |
| `NOXTLS_FEATURE_CERT` | `NOXTLS_FEATURE_PKC` and `NOXTLS_FEATURE_HASH` |
| `NOXTLS_HAVE_CERT_WRITE` | `NOXTLS_FEATURE_CERT` and `NOXTLS_FEATURE_PKC` |
| `NOXTLS_FEATURE_TLS` | `CERT`, `PKC`, `ENCRYPTION`, `HASH`, `HMAC`, `HKDF`, `DRBG`, `SHA256`, and at least one AEAD (`NOXTLS_FEATURE_AES_GCM` or `NOXTLS_FEATURE_CHACHA20_POLY1305`) |
| `NOXTLS_FEATURE_TLS10`, `TLS11`, `TLS12`, `TLS13`, `DTLS` | `NOXTLS_FEATURE_TLS` |
| `NOXTLS_FEATURE_ECDSA`, `NOXTLS_FEATURE_ECDH` | `NOXTLS_FEATURE_ECC` |
| `NOXTLS_FEATURE_X25519`, `X448`, `ED25519` | `NOXTLS_FEATURE_PKC` |
| `NOXTLS_FEATURE_ED448` | `NOXTLS_FEATURE_PKC` and `NOXTLS_FEATURE_SHA3` (SHAKE256) |
| `NOXTLS_FEATURE_ML_KEM`, `ML_DSA`, `FALCON` | `NOXTLS_FEATURE_PKC` |
| `NOXTLS_FEATURE_HQC` | `PKC`, `SHA3` and `AES_256` |
| `NOXTLS_FEATURE_SLH_DSA` | `PKC`, `DRBG`, `SHA3`, `SHA256` and `SHA512` |
| `NOXTLS_FEATURE_LMS_HSS`, `NOXTLS_FEATURE_XMSS` | `PKC` and `SHA256` |
| `NOXTLS_FEATURE_SPAKE2P` | `PKC`, `ECC`, `SHA256`, `HMAC`, `HKDF`, `DRBG`, and `NOXTLS_FEATURE_SPAKE2P_RFC9383` or `NOXTLS_FEATURE_SPAKE2P_MATTER` |
| `NOXTLS_FEATURE_MATTER_PASE` | `SPAKE2P`, `SPAKE2P_MATTER` and `PBKDF2` |
| `NOXTLS_FEATURE_ECJPAKE` | `PKC`, `ECC`, `SHA256` and `DRBG` |
| `NOXTLS_FEATURE_DTLS_ECJPAKE` | `ECJPAKE`, `TLS`, `TLS12`, `DTLS` and `AES_CCM` |
| `NOXTLS_FEATURE_ATECC608` | `ECC`, `ECDSA` and `ECDH` |
| `NOXTLS_FEATURE_ATECC608_ENTROPY` | `NOXTLS_FEATURE_ATECC608`. Cannot be combined with the nRF54 entropy port. |

Profile and policy checks:

| Setting | Constraint |
|---|---|
| `NOXTLS_PROFILE_CRYPTO_ONLY` | `NOXTLS_FEATURE_TLS=0` and `NOXTLS_FEATURE_CERT=0` |
| `NOXTLS_CNSA2_TLS13` | TLS 1.3, X.509, ML-KEM, ML-DSA, AES-256-GCM, SHA-384 and SHA-3 enabled. Only TLS 1.3 and DTLS 1.3 are permitted. |
| `NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE` | `NOXTLS_CT_COMPARE=0` |
| `NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT` | `NOXTLS_CT_COMPARE=1`, `NOXTLS_AES_CONSTANT_TIME=1` and `NOXTLS_GCM_TABLE_BITS=0` |
| Hardware accelerator backends (`NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL`, `NOXTLS_FEATURE_STM32WB_HW_ACCEL`, the CC13xx and NoxV selections) | One backend per engine. The AES backends require `NOXTLS_FEATURE_AES=1`. |
| `NOXTLS_X509_CHAIN_INITIAL_CAPACITY` | A non-zero value that fits in `uint32_t` |

The header is the authority. Read `noxtls_check_config.h` for the exact condition behind a message.

## Fixing an error

The message names the flag and the missing requirement, for example:

```text
#error "NOXTLS_FEATURE_ED448 requires NOXTLS_FEATURE_SHA3 (for SHAKE256)."
```

1. Find the flag in the table above.
2. Enable the required feature (`-DNOXTLS_CFG_FEATURE_SHA3=ON`), or disable the feature that needs it (`-DNOXTLS_CFG_FEATURE_ED448=OFF`).
3. Configure again in a clean build directory so that cached options do not hide the change.

If the error appears only when compiling your application and not the library, your application is being compiled with different definitions than the library. Link the CMake targets so that their compile definitions propagate, and do not define `NOXTLS_FEATURE_*` by hand.

## See also

- [Configuration guide](../configuration-guide.md) for the full list of options and defaults
- [Footprint tuning](../guides/footprint-tuning.md)
- [Version macros](./version.md)

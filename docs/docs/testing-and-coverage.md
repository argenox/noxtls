---
sidebar_position: 3
title: Testing & Code Coverage
description: "NoxTLS 0.5.50 verification summary: host CTest matrices, OEM unit tests, QEMU and live silicon Known-Answer Tests, static analysis gates, and gcov/gcovr line, branch, and function coverage."
keywords:
  - noxtls
  - testing
  - code coverage
  - unit tests
  - kat
  - static analysis
  - quality
---

# Testing & Code Coverage (NoxTLS 0.5.50)

Every NoxTLS release is qualified across automated host test presets, cross-target emulation, live microcontroller hardware Known-Answer Tests (KATs), static analysis gates, and gcov/gcovr branch coverage.

## Host & Cross-Target Test Suites

| Suite / Preset | Configuration | Result | Notes |
|---|---|---:|---|
| **Host CTest (`heap-full`)** | Full classical + PQC + TLS/DTLS + PSA + AES-NI/SHA-NI | **804 tests (0 failed)** | 787 passed, 17 skipped |
| **Host CTest (`static-memory`)** | `NOXTLS_CONFIG_STATIC_MEMORY=ON` (heap-free build + `nm` symbol gate) | **168 tests (0 failed)** | 165 passed, 3 skipped |
| **Host CTest (`nodtls`)** | `NOXTLS_CFG_FEATURE_DTLS=OFF` | **3 / 3 passed** | Non-blocking I/O, DTLS stub, TLS 1.3 X25519+AES-GCM |
| **Standalone `noxtls_nrf54_ut`** | CRACEN PKE / AES / HASH / microcode fault-handling unit tests | **29 / 29 passed** | Includes PKE error recovery & SW fallback checks |
| **OEM Unit Test Suite (`UTNox`)** | Default CTest (incl. 4-profile config matrix), standalone tests, `pq_pake` | **332 / 332 passed** | 144 default + 159 standalone + 29 PQ/PAKE |
| **QEMU Arm Cortex-M4 & Cortex-M3** | Thumb-2 / `UMAAL` / DSP ECC, ChaCha20, Poly1305, RSA, ML-KEM, ML-DSA KATs | **PASS (0 failures)** | Cross-compiled with `arm-none-eabi-gcc` 14.2.1 |
| **Live Embedded Silicon KATs** | nRF52840, nRF54L15, ESP32-S31 (+ NoxOS concurrency), STM32F439ZI, STM32U575ZI-Q | **PASS on all 5 boards** | Every benchmark binary runs on-board `VALIDATION\|PASS` before timing |
| **NoxADK Integration (`secure_coap_led`)** | DTLS/CoAP embedded stack integration | **4 / 4 passed** | Plus ESP32-S31 bare-metal `hw_noxtls` **14 / 14 passed** |

## Library Code Coverage (`noxtls-lib/`)

Measured with `scripts/run_coverage.py` using MinGW GCC `16.1.0` across `1,245` `.gcno` compilation units covering the core TLS/DTLS, X.509, classical crypto, and post-quantum library sources:

| Metric | Covered / Total | Coverage |
|---|---:|---:|
| **Functions** | `4,347 / 4,659` | **93.3%** |
| **Lines** | `74,712 / 89,248` | **83.7%** |
| **Branches** | `41,936 / 69,817` | **60.1%** |

## Static Analysis & Policy Gates

| Gate | Tool & Configuration | 0.5.50 Status |
|---|---|---|
| **MISRA C:2025** | CodeNox `0.2.1`, Cortex-M4 (`arm-gnu` 14.2, 155 TUs, all PQC enabled) | **PASS (exit 0)** - 0 conclusive Mandatory, **17 conclusive Required** (−207 vs 0.5.0; **0** with `NOXTLS_CONFIG_STATIC_MEMORY=1` & `NOXTLS_HAVE_FILE_IO=0`) |
| **Cppcheck** | `--check-level=exhaustive --error-exitcode=1` across default, PQ+PSA+AES-NI, and vendor ports | **PASS (exit 0)** - 0 new suppressions |
| **Clang-Tidy** | `clang-analyzer-*` and project checks | **PASS** - 0 errors |
| **Allocator Policy** | `scripts/check_allocator_policy.py` | **PASS** - raw `malloc`/`free` isolated to allocator implementation |
| **Static Memory Symbol Gate** | `ut/static_memory` (`nm` link audit) | **PASS** - zero heap symbols linked when `NOXTLS_CONFIG_STATIC_MEMORY=1` |

See [MISRA C:2025](./misra-c.md) for the detailed CodeNox breakdown and Dir 4.3 deviation records, and [Benchmarks](./benchmarks/index.mdx) for live per-board performance and validation proofs.

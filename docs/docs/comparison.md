---
title: NoxTLS Compared
sidebar_label: Comparison
description: "How NoxTLS 0.5.50 compares with other embedded TLS and cryptography libraries on flash, RAM, handshake time, secure boot verification, post-quantum support and hardware acceleration, measured on the same boards."
keywords:
  - noxtls
  - embedded tls library comparison
  - tls library for microcontrollers
  - tls 1.3 cortex-m
  - post-quantum tls embedded
  - flash footprint
  - handshake benchmark
---

# NoxTLS compared with other embedded TLS libraries

This page puts the measurements from the [benchmark report](./benchmarks/index.mdx) side by side, so you can judge NoxTLS against the libraries you may already use. Every number here is quoted from a benchmark page for **NoxTLS 0.5.50**. Nothing on this page is measured separately.

## How the comparison was made

Each library is built into its own bare-metal image with the same compiler, flags, linker settings, startup code and timer, then flashed to the same board. Every image runs known-answer tests on the board before its timings are accepted. The full rules are in the [fairness policy](./benchmarks/index.mdx#fairness--apples-to-apples-policy).

Third-party libraries are anonymized. The labels are the same ones used across the benchmark pages:

| Label | What it is |
|---|---|
| **NoxTLS-SW** | NoxTLS 0.5.50, software only |
| **NoxTLS-HW** | NoxTLS 0.5.50 with its hardware accelerator drivers for the board |
| **Library A** | A widely used open source C TLS and crypto library. Tested with its classical algorithms. The tested build has no Ed25519, ML-KEM or ML-DSA. |
| **Library A (HW ALT)** | Library A using its hardware acceleration hooks on the same peripherals as NoxTLS-HW |
| **Library B** | A widely used commercial, dual-licensed TLS and crypto library, built with its Cortex-M assembly math and with ML-KEM-768 and ML-DSA-65 enabled |
| **Vendor HW SDK** | The silicon vendor's own hardware crypto library, on the Nordic boards |

## At a glance

Measured on an STM32U575ZI-Q (Cortex-M33F at 160 MHz, `arm-none-eabi-gcc` 14.2.1, `-O2`). Times are in milliseconds and lower is better.

| | NoxTLS-HW | Library A (HW ALT) | Library B |
|---|---:|---:|---:|
| TLS 1.3 mutual TLS handshake (P-256) | **36.20** | 552.13 | 43.22 |
| TLS 1.3 hybrid post-quantum handshake | **27.05** | not in tested build | 46.83 |
| Verify a 512 KB image, ECDSA P-256 | **17.76** | 181.41 | 152.38 |
| Verify a 512 KB image, RSA-2048 | **12.70** | 20.67 | 146.95 |
| Verify a 512 KB image, ML-DSA-65 | **295.60** | not in tested build | 387.24 |
| Encrypt a 64 KB stream, AES-128-GCM | **40.73** | 56.70 | 47.84 |
| Encrypt a 64 KB stream, ChaCha20-Poly1305 | **12.72** | 18.16 | 15.24 |
| Flash, classical plus ML-KEM-768 and ML-DSA-65 | **198.1 KB** | not in tested build | 300.4 KB |

The STM32U575 has a hardware hash peripheral but no AES or public-key peripheral, so the handshake and stream figures are close to software-only results. Source: [STM32U575ZI-Q benchmarks](./benchmarks/stm32u575.mdx).

## Algorithm coverage in the tested builds

| | NoxTLS | Library A | Library B |
|---|---|---|---|
| Classical suite (AES, SHA-2, RSA, ECDSA, ECDH) | Yes | Yes | Yes |
| Ed25519 | Yes | Not in tested build | Yes |
| ML-KEM-768 and ML-DSA-65 | Yes | Not in tested build | Yes |
| Hybrid post-quantum TLS 1.3 handshake | Yes | Not in tested build | Yes |
| Operations in the benchmark matrix | 33 | 26 | 33 |

This table describes the builds that were measured. It is not a statement about every configuration of each library.

## Flash and static RAM

All figures are kilobytes for a single-library image that links every enabled algorithm.

| Board | NoxTLS-SW flash | NoxTLS-HW flash | Library B flash | NoxTLS-HW against Library B |
|---|---:|---:|---:|---:|
| nRF52840 DK (Cortex-M4F) | 189.9 | 216.8 | 299.1 | 27.5% smaller |
| STM32F439ZI (Cortex-M4F) | 195.0 | 209.2 | 303.8 | 31.1% smaller |
| STM32U575ZI-Q (Cortex-M33F) | 197.0 | 198.1 | 300.4 | 34.1% smaller |

On the STM32U575 with the scope each library was built with:

| Library | Scope | Flash (KB) | Static RAM (KB) |
|---|---|---:|---:|
| NoxTLS-SW | Classical, Ed25519, ML-KEM-768, ML-DSA-65 | 197.0 | 23.0 |
| NoxTLS-HW | Same, plus the hardware hash driver | 198.1 | 23.0 |
| Library B | Classical, Ed25519, ML-KEM-768, ML-DSA-65 | 300.4 | 21.0 |
| Library A | Classical only, 26 operations | 83.9 | 11.3 |
| Library A (HW ALT) | Classical only, plus hardware hash | 82.2 | 11.3 |

Library A's image is smaller because it contains fewer algorithms. It is not a like-for-like row. These images link every enabled algorithm whole. A product that enables only what it ships is much smaller, and the [memory usage](./memory-usage.md#ram-tuning-reference) page shows how to measure your own configuration.

## End-to-end scenarios across boards

NoxTLS-HW times, with the ratio to each reference in brackets. A ratio above 1 means NoxTLS is faster.

| Board | TLS 1.3 mTLS (P-256) | TLS 1.3 hybrid PQ | 512 KB boot verify (ECDSA P-256) |
|---|---|---|---|
| nRF54L15 DK | 9.11 ms (10.2× Vendor SW) | 12.17 ms (2.69× Vendor SW) | 7.64 ms (0.96× Vendor HW, 27.6× Vendor SW) |
| STM32U575ZI-Q | 36.20 ms (15.3× Library A, 1.19× Library B) | 27.05 ms (1.73× Library B) | 17.76 ms (10.2× Library A HW, 8.58× Library B) |
| STM32F439ZI | 40.36 ms (14.3× Library A, 1.28× Library B) | 30.69 ms (1.74× Library B) | 21.05 ms (8.99× Library A HW, 7.51× Library B) |
| ESP32-S31 | 39.80 ms (1.10× Library A HW, 6.52× Library B) | not measured (429 KB SRAM) | 49.43 ms (1.11× Library A HW, 3.96× Library B) |
| nRF52840 DK | 94.38 ms (1.29× Vendor HW, 1.38× Library B) | 90.55 ms (1.70× Library B) | 94.37 ms (1.58× Vendor HW, 4.36× Library B) |

The nRF54L15 mutual TLS figure includes NoxTLS's default fault-injection double-check, which adds 2.58 ms. Full tables, including the split between hashing and signature verification, are in [Real-World Scenarios](./benchmarks/real-world.mdx).

## Hardware acceleration on the same peripherals

NoxTLS-HW throughput divided by the reference's throughput when both drive the same peripheral. The reference is the vendor's hardware SDK on the Nordic boards and Library A (HW ALT) on the others. A value of 1.00 is parity.

| Operation | nRF52840 | nRF54L15 | ESP32-S31 | STM32F439 | STM32U575 |
|---|---:|---:|---:|---:|---:|
| AES-128-CBC | 3.60× | 4.53× | 0.99× | 1.45× | no AES peripheral |
| AES-128-CTR | 3.69× | 4.54× | 0.99× | 1.47× | no AES peripheral |
| AES-128-GCM | not listed | 3.42× | 2.39× | 20.59× | no AES peripheral |
| AES-128-CMAC | 6.33× | 10.29× | 1.02× | 7.12× | no AES peripheral |
| HMAC-SHA256 | 1.44× | 8.56× | 1.11× | 4.07× | 1.49× |
| RSA-2048 sign | 1.02× | 2.24× | 1.61× | not listed | not listed |

## Where the reference libraries are ahead

The benchmark pages record every case where a reference is faster or smaller. The main ones:

- **Smaller classical-only image.** Library A built with classical algorithms only is 83.9 KB of flash and 11.3 KB of static RAM on the STM32U575. The NoxTLS image it is charted against carries Ed25519 and post-quantum algorithms as well and is 197.0 KB and 23.0 KB.
- **Static RAM against Library B.** With the same algorithms, Library B uses 21.0 KB of static RAM on the STM32U575 and NoxTLS uses 23.0 KB.
- **Boot verification on the nRF54L15.** The vendor's hardware SDK is slightly faster for a 512 KB image: NoxTLS is at 0.96× with ECDSA P-256 and 0.95× with RSA-2048. ECDSA on that board is at parity, between 0.97× and 1.00×.
- **AES-CBC and AES-CTR on the ESP32-S31.** Both libraries are limited by the peripheral, and NoxTLS is at 0.99×.
- **Hybrid post-quantum handshake on a desktop host.** On x86-64, Library B is faster and NoxTLS is at 0.83×.

## API and integration differences

These are properties of NoxTLS that differ from the common pattern in other embedded TLS libraries:

| Topic | NoxTLS |
|---|---|
| Objects | One connection object holds configuration and state. There is no separate shared configuration object. |
| Random numbers | The library owns its DRBGs. You install an entropy source once. |
| Server verification | A client always verifies the server chain. The unified API has no call that turns it off. |
| Return values | Every call returns a status code. Byte counts come back through a length pointer. |
| Configuration | CMake options and named profiles such as `minimal_tls_client`. |
| Memory | C library heap, a capped static pool, or build-time sized memory with no heap. See [Static memory](./static-memory.md). |
| Coding standard | Developed against [MISRA C:2025](./misra-c.md). |
| Licence | GPLv2, or a commercial licence from Argenox. |

If your application depends on a call NoxTLS does not have, plan for that work before you switch. The API reference for each area is under [Crypto API](./api/README.md) and [TLS component](./tls.md).

## Reproduce the numbers

Each board page lists the exact hardware, clock, compiler and flags, and the on-board validation result:

- [Nordic nRF52840 DK](./benchmarks/nrf52840.mdx)
- [Nordic nRF54L15 DK](./benchmarks/nrf54l15.mdx)
- [Espressif ESP32-S31](./benchmarks/esp32s31.mdx)
- [STM32F439ZI](./benchmarks/stm32f439.mdx)
- [STM32U575ZI-Q](./benchmarks/stm32u575.mdx)
- [Host x86-64](./benchmarks/host-x86_64.mdx)

Your results will differ with compiler, optimization level and configuration. Measure the build you intend to ship.

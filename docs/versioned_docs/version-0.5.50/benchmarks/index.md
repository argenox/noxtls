---
sidebar_position: 1
title: Benchmarks Overview
description: "Fair, apples-to-apples NoxTLS 0.5.50 cryptographic benchmarks across 5 live embedded microcontrollers and Host x86_64, with full test conditions, hardware proofs, and anonymized reference comparisons."
keywords:
  - noxtls
  - benchmarks
  - embedded cryptography
  - cortex-m4
  - cortex-m33
  - risc-v
  - post-quantum
  - hardware acceleration
---

import BenchmarkChart from '@site/src/components/BenchmarkChart';

# Benchmarks (NoxTLS 0.5.50)

This section documents verified **NoxTLS 0.5.50** cryptographic performance and memory-footprint benchmarks measured on **five live physical microcontrollers** and **Host x86_64**—covering both per-primitive benchmarks and **[Real-World Application Scenarios](./real-world.md)** (512 KB firmware secure-boot verification, TLS 1.3 mTLS and Hybrid Post-Quantum handshakes, and 64 KB encrypted TLS record streams). Every embedded benchmark was compiled as isolated single-library ELF images, flashed onto real silicon, validated with on-board Known-Answer Tests (KATs), and timed with dedicated hardware cycle counters.

## Fairness & Apples-to-Apples Policy

Benchmarks are only useful when they reflect reality rather than cherry-picked configurations. Every page in this section follows strict reproducibility and transparency rules:

1. **Isolated single-library images:** Each library is compiled and linked into its own standalone ELF image using the same compiler, optimization flags, linker garbage collection, startup code, and hardware timer harness.
2. **Same-silicon HW-vs-HW comparisons:** Wherever a reference library supports hardware acceleration on the same board, we test **both** pure software (`SW`) and hardware-accelerated (`HW`) builds wired to the **exact same silicon peripherals** (and report live hardware register / telemetry counters proving hardware execution).
3. **Full disclosure of scope & caveats:** Algorithm scope differences (such as classical-only vs classical + Ed25519 + ML-KEM-768 + ML-DSA-65), hardware peripheral gaps, security trade-offs (such as fault-injection double-checks or key-register wiping), and every metric where a reference library is faster than NoxTLS are explicitly documented on each platform page.
4. **On-board correctness verification:** Every timed image executes on-board cryptographic self-checks (`VALIDATION|PASS`) before timing results are accepted.

## Reference Library Legend (Anonymized)

To avoid trademark issues while keeping comparisons transparent and apples-to-apples, third-party reference libraries are identified by consistent, neutral labels across all benchmark and footprint pages:

| Label | Description |
|---|---|
| **`NoxTLS-SW`** | NoxTLS `0.5.50` pure software build (Cortex-M Thumb-2 / `UMAAL` / DSP ASM on Arm; portable C with 32-bit Keccak/SHA-512 on RV32; portable C on x86_64). Full classical + Ed25519 + ML-KEM-768 + ML-DSA-65 suite. |
| **`NoxTLS-HW`** | NoxTLS `0.5.50` with clean-room register-level hardware accelerator drivers for the target silicon (zero proprietary vendor crypto binaries) and smart software dispatch where silicon lacks a primitive or where software is faster. |
| **`Library A (SW)`** | Widely used open-source C reference embedded TLS/crypto library (classical suite in pure C software; does not include Ed25519, ML-KEM-768, or ML-DSA-65). |
| **`Library A (HW ALT)`** | The same `Library A` wired via its standard hardware-acceleration ALT hooks to the **exact same silicon peripherals** as `NoxTLS-HW` (ESP32-S31 AES/SHA/PKA, STM32F439ZI CRYP+HASH, STM32U575ZI-Q HASH; and AES-NI / PCLMULQDQ on Host x86_64). |
| **`Library B (SW ASM)`** | Widely used commercial/dual-licensed embedded TLS/crypto library configured with Cortex-M single-precision ASM math + ML-KEM-768 + ML-DSA-65 enabled (or portable C / SP-C32 on RV32 and Windows Host x86_64, explicitly noted per platform). |
| **`Vendor HW SDK`** | The silicon vendor's official hardware-accelerated crypto driver/library (`CryptoCell-310 HW` on nRF52840; `CRACEN PSA HW` on nRF54L15). |
| **`Vendor SW ASM`** | The silicon vendor's official hand-tuned Cortex-M33 assembly software crypto library (including ML-KEM-768 + ML-DSA-65) on nRF54L15. |

## Cross-Platform Summary

<BenchmarkChart
  title="Cross-Platform Hardware Speedup vs Same-Silicon Reference (Higher = Faster)"
  subtitle="Measured NoxTLS-HW speedup ratio against Vendor HW SDK (nRF52840, nRF54L15) or Library A HW ALT (ESP32-S31, STM32F439, STM32U575) on identical peripherals"
  unit="x"
  higherIsBetter={true}
  defaultScale="linear"
  decimals={2}
  series={[
    { key: 'nrf52840', label: 'nRF52840 (CC310)', color: '#00aaff' },
    { key: 'nrf54l15', label: 'nRF54L15 (CRACEN)', color: '#0ea5a4' },
    { key: 'esp32s31', label: 'ESP32-S31 (RV32 HW)', color: '#8b5cf6' },
    { key: 'stm32f439', label: 'STM32F439 (CRYP+HASH)', color: '#f59e0b' },
    { key: 'stm32u575', label: 'STM32U575 (HASH)', color: '#ec4899' },
  ]}
  data={[
    { name: 'AES-128-CBC (1KB / 4KB)', nrf52840: 3.60, nrf54l15: 4.53, esp32s31: 0.99, stm32f439: 1.45 },
    { name: 'AES-128-CTR (1KB / 4KB)', nrf52840: 3.69, nrf54l15: 4.54, esp32s31: 0.99, stm32f439: 1.47 },
    { name: 'AES-128-GCM (1KB / 4KB)', nrf54l15: 3.42, esp32s31: 2.39, stm32f439: 20.59 },
    { name: 'AES-128-CMAC (1KB / 4KB)', nrf52840: 6.33, nrf54l15: 10.29, esp32s31: 1.02, stm32f439: 7.12 },
    { name: 'HMAC-SHA256 (1KB / 4KB)', nrf52840: 1.44, nrf54l15: 8.56, esp32s31: 1.11, stm32f439: 4.07, stm32u575: 1.49 },
    { name: 'RSA-2048 Sign', nrf52840: 1.02, nrf54l15: 2.24, esp32s31: 1.61 },
  ]}
  note="1.00x indicates identical-peripheral hardware parity; click any platform pill above to isolate specific boards, or toggle Linear/Log scale."
/>

<BenchmarkChart
  title="Embedded Flash Footprint (Full Classical + ML-KEM-768 + ML-DSA-65 Builds)"
  subtitle="Isolated single-library ELF Flash (text + data, KB) comparing NoxTLS against Library B (SW ASM) with identical 33-op algorithm coverage"
  unit="KB"
  higherIsBetter={false}
  defaultScale="linear"
  allowLogToggle={false}
  decimals={1}
  series={[
    { key: 'noxSw', label: 'NoxTLS-SW', color: '#0ea5a4' },
    { key: 'noxHw', label: 'NoxTLS-HW', color: '#00aaff' },
    { key: 'libB', label: 'Library B (SW ASM)', color: '#a855f7' },
  ]}
  data={[
    { name: 'nRF52840 DK', sublabel: 'Cortex-M4F + CC310', noxSw: 189.9, noxHw: 216.8, libB: 299.1 },
    { name: 'STM32F439ZI', sublabel: 'Cortex-M4F + CRYP/HASH', noxSw: 195.0, noxHw: 209.2, libB: 303.8 },
    { name: 'STM32U575ZI-Q', sublabel: 'Cortex-M33F + HASH', noxSw: 197.0, noxHw: 198.1, libB: 300.4 },
  ]}
  note="Lower is better. NoxTLS-HW includes clean-room hardware accelerator drivers in addition to full classical + ML-KEM-768 + ML-DSA-65."
/>

| Platform | CPU & Clock | Hardware Crypto Silicon | NoxTLS Key Highlights | Detailed Report |
|---|---|---|---|---|
| **Nordic nRF52840 DK** | Cortex-M4F @ 64 MHz | CryptoCell-310 (Bulk DMA AES/SHA-256 + PKA RSA/ECC) | Clean-room CC310 Bulk DMA + PKA: AES-CBC/CTR/CMAC `18.5–19.1 MB/s` (**3.60×–6.33×** `Vendor HW SDK`), SHA-256 1KB `11.1 MB/s` (**1.85×**), RSA-2048 sign `124.5 ms` (**1.02×**) & verify `3.36 ms` (**1.71×**), P-384 **1.31×–2.17×**, P-256 **1.10×–1.75×**, X25519 `11.49 ms` (**1.02×**); **216.8 KB Flash** HW (**27.5% smaller** than `Library B`) | [nRF52840 DK](./nrf52840.md) |
| **Nordic nRF54L15 DK** | Cortex-M33F @ 128 MHz | Full CRACEN (`BA411` AES/CMAC, `BA413` SHA-2/HMAC, `BA417` ChaCha20-Poly1305, `BA418` SHA-3/Keccak, `BA414EP` PKE) | **10.29×** CMAC, **8.56×** HMAC, **4.53×–4.54×** AES CBC/CTR, **3.42×** GCM, **3.11×** ChaCha20-Poly1305, **2.24×** RSA-2048 sign (`20.70 ms`), **1.01×–1.07×** X25519/Ed25519 sign, **0.97×–1.00×** ECDSA parity (`ecc_fb=0`); HW Keccak lifts **ML-KEM-768 1.62×–2.08×** & **ML-DSA-65 1.89×–2.43×** vs `Vendor SW ASM` (`18.8 KB` less static RAM) | [nRF54L15 DK](./nrf54l15.md) |
| **Espressif ESP32-S31 + NoxOS** | HP RISC-V RV32 @ 320 MHz | AES, SHA-256/384/512, ECC/ECDSA, 4096-bit RSA PKA | Smart-dispatch HW port on identical `libnox_driver_lib.a` peripherals: AES-ECB **1.73×**, GCM **2.39×**, CTR-DRBG **2.16×**, SHA-256/384/512 **1.05×–1.12×**, RSA-2048 sign **97.38 ms** (**1.61×**) & verify **6.63 ms** (**1.43×**), P-256/P-384 keygen & sign **1.37×–1.82×** vs `Library A (HW ALT)`; hardware-bound parity on CBC/CTR/ECDH/ECDSA verify | [ESP32-S31 + NoxOS](./esp32s31.md) |
| **STM32F439ZI Nucleo-144** | Cortex-M4F @ 180 MHz | Pipelined CRYP (AES/GCM/CCM/CMAC) + HASH (SHA-256 & HW HMAC) | Identical CRYP+HASH silicon vs `Library A (HW ALT)`: `AES-ECB 16B` **1.22 us** (**1.15×**), `CBC/CTR` **48.4/47.6 MB/s** (**1.45×–1.47×**), `GCM` **20.59×**, `CMAC` **7.12×**, `CCM` **6.51×**, `HMAC` **4.07×**, `CTR-DRBG` **1.46×**; **209.2 KB Flash** HW (**31.1% smaller** than `Library B`) | [STM32F439ZI](./stm32f439.md) |
| **STM32U575ZI-Q Nucleo-144** | Cortex-M33F @ 160 MHz | HASH (SHA-256 / SHA-224) + RNG *(no AES/PKA on U575)* | Hardware HASH `39.8 MB/s` SHA-256 (**1.02×** `Library A HW ALT`) & `18.5 MB/s` HMAC (**1.49×**); Cortex-M33 SW `RSA-2048 sign` **122.84 ms** (**1.17×** `Library B`), `SHA3-256` **535.6 us** (**1.64×**), `ML-KEM-768` **1.35×–1.44×**, `ML-DSA-65 verify` **1.72×**, SW `SHA-256` **1.10×**; **198.1 KB Flash** HW (**34.1% smaller** than `Library B`) | [STM32U575ZI-Q](./stm32u575.md) |
| **Host x86_64** | Desktop x86_64 (Windows, GCC 16.1) | AES-NI, PCLMULQDQ, SHA-NI, AVX2 | **1,877 MB/s** SHA-256 (**6.61×** `Library A`), **1,742 MB/s** AES-128-GCM (**4.88×** `Library A`), **1,432 MB/s** ChaCha20-Poly1305 (**3.97×** `Library A`); full 5-run avg/min/max & transparent PE/COFF disclosure | [Host x86_64](./host-x86_64.md) |

## Real-World Application Scenarios Summary

End-to-end workloads measured directly on all five microcontrollers and Host x86_64 (full charts, hash/verify splits, and validation proofs in [Real-World Scenarios](./real-world.md)):

| Platform | 512 KB Boot Verify (ECDSA P-256) | 512 KB Boot Verify (RSA-2048) | 512 KB CNSA 2.0 PQ Boot (ML-DSA-65) | TLS 1.3 mTLS (P-256) | TLS 1.3 Hybrid PQ | 64 KB OTA (AES-GCM / ChaCha20) |
|---|---:|---:|---:|---:|---:|---:|
| **nRF54L15 DK** (`NoxTLS-HW`) | **7.64 ms** (`0.96×` Vendor HW, `27.6×` Vendor SW) | **7.33 ms** (`0.95×` Vendor HW, `26.2×` Vendor SW) | **14.34 ms** (**24.5×** Vendor SW) | **9.11 ms**\* (`10.2×` Vendor SW) | **12.17 ms** (**2.69×** Vendor SW) | **2.15 ms** (**3.49×**) / **2.15 ms** (**2.93×**) |
| **STM32U575ZI-Q** (`NoxTLS-HW`) | **17.76 ms** (**10.2×** Lib A HW, **8.58×** Lib B) | **12.70 ms** (**1.63×** Lib A HW, **11.6×** Lib B) | **295.60 ms** (**1.31×** Lib B) | **36.20 ms** (**15.3×** Lib A, **1.19×** Lib B) | **27.05 ms** (**1.73×** Lib B) | **40.73 ms** (**1.39×**) / **12.72 ms** (**1.43×**) |
| **STM32F439ZI** (`NoxTLS-HW`) | **21.05 ms** (**8.99×** Lib A HW, **7.51×** Lib B) | **14.82 ms** (**1.47×** Lib A HW, **10.3×** Lib B) | **297.47 ms** (**1.44×** Lib B) | **40.36 ms** (**14.3×** Lib A, **1.28×** Lib B) | **30.69 ms** (**1.74×** Lib B) | **33.64 ms** (**1.25×**) / **9.47 ms** (**2.10×**) |
| **ESP32-S31 + NoxOS** (`NoxTLS-HW`) | **49.43 ms** (**1.11×** Lib A HW, **3.96×** Lib B) | **45.78 ms** (**1.19×** Lib A HW, **2.93×** Lib B) | N/A *(429 KB SRAM)* | **39.80 ms** (**1.10×** Lib A HW, **6.52×** Lib B) | N/A *(429 KB SRAM)* | **20.11 ms** (**2.31×**) / **8.30 ms** (**1.08×**) |
| **nRF52840 DK** (`NoxTLS-HW`) | **94.37 ms** (**1.58×** Vendor HW, **4.36×** Lib B) | **76.85 ms** (**1.71×** Vendor HW, **5.16×** Lib B) | **932.97 ms** (**1.39×** Lib B) | **94.38 ms** (**1.29×** Vendor HW, **1.38×** Lib B) | **90.55 ms** (**1.70×** Lib B) | **63.15 ms** (**2.83×**) / **24.58 ms** (**2.16×**) |
| **Host x86_64** (`HW ON`) | **0.438 ms** (**6.34×** Lib A, **5.43×** Lib B) | **0.307 ms** (**6.46×** Lib A, **5.24×** Lib B) | **1.012 ms** (**1.08×** Lib B) | **0.554 ms** (**4.90×** Lib A, **9.38×** Lib B) | **0.203 ms** (`0.83×` Lib B) | **54.2 us** (**4.57×**) / **57.3 us** (**3.44×**) |

*\*nRF54L15 mTLS includes default fault-injection double-check (`+2.58 ms` on keygen+ECDH; ~`6.53 ms` single-pass).*

## Release Qualification & Test Coverage (0.5.50)

Alongside hardware benchmarking, NoxTLS 0.5.50 passed:

- **Host CTest (100% pass, 0 failures across 4 suites):** `heap-full` **804 tests** (787 passed, 17 skipped), `static-memory` **168 tests** (165 passed, 3 skipped), `nodtls` **3/3 passed**, and standalone `noxtls_nrf54_ut` **29/29 passed**.
- **Cross-target & integration suites:** QEMU Cortex-M4 & Cortex-M3 ECC / ChaCha20 / Poly1305 / RSA / ML-KEM / ML-DSA KATs, bare-metal ESP32-S31 `hw_noxtls` (**14/14 PASS**), and NoxADK `secure_coap_led` (**4/4 PASS**).
- **Combined `noxtls-lib/` coverage (`scripts/run_coverage.py`, MinGW GCC 16.1.0, 1,245 `.gcno` units):** **83.7% lines** (`74,712 / 89,248`), **60.1% branches** (`41,936 / 69,817`), **93.3% functions** (`4,347 / 4,659`).
- **MISRA C:2025 & Static Analysis:** See [MISRA C:2025](../misra-c.md) for CodeNox 0.2.1 (`155 TUs`, exit 0, 0 conclusive Mandatory, **17 conclusive Required** = 207 fewer than 0.5.0 and **0** in heap-free, stdio-free builds), Cppcheck exhaustive (exit 0), and Clang-Tidy (0 errors).

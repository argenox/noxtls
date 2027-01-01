---
sidebar_position: 2
title: Real-World Scenarios
description: "End-to-end real-world cryptographic application benchmarks for NoxTLS 0.5.50 across 5 microcontrollers and Host x86_64: 512 KB secure boot verification (ECDSA, RSA, Ed25519, CNSA 2.0 ML-DSA-65), TLS 1.3 mTLS and Hybrid PQ handshakes, and 64 KB encrypted TLS record streams."
keywords:
  - noxtls
  - real-world benchmarks
  - secure boot
  - firmware verification
  - tls 1.3 handshake
  - post-quantum
  - ota encryption
---

import BenchmarkChart from '@site/src/components/BenchmarkChart';

# Real-World Application Benchmarks

Microbenchmarks measure individual primitives in isolation; production systems chain hashing, signature verification, key exchange, key schedule derivation, and per-record AEAD framing end-to-end. This page measures **eight real-world cryptographic workloads** directly on **five microcontrollers** and **Host x86_64**, using isolated single-library builds and on-board cryptographic verification (`VALIDATION|PASS` plus bit-identical cross-library digests and 1-bit tamper rejection).

## Scenarios Measured

1. **512 KB Secure Boot — ECDSA P-256 (`fw_verify_512k_ecdsa_p256`):** Stream **512 KB** (`128 × 4 KB` chunks from Flash on Flash-based MCUs; SRAM on RAM-loaded ESP32-S31) through `SHA-256`, then verify a real ECDSA P-256 signature over the 32-byte digest.
2. **512 KB Secure Boot — RSA-2048 (`fw_verify_512k_rsa2048`):** Stream **512 KB** through `SHA-256` and verify a real RSA-2048 (`e = 65537`) signature.
3. **512 KB Secure Boot — Ed25519 (`fw_verify_512k_ed25519`):** Stream **512 KB** through `SHA-512` and verify a real Ed25519 signature over the 64-byte digest.
4. **512 KB CNSA 2.0 Post-Quantum Secure Boot (`fw_verify_512k_mldsa65`):** Stream **512 KB** through **SHA-384** (CNSA 2.0 digest) and verify a real **ML-DSA-65** (FIPS 204) signature.
5. **TLS 1.3 Mutual-Auth Handshake Crypto (`tls13_mtls_handshake_p256`):** Client-side mTLS 1.3 crypto workload — ephemeral `P-256 keygen` + `ECDH P-256` + `2× ECDSA P-256 verify` (leaf cert + CertificateVerify) + `1× ECDSA P-256 sign` (client CertificateVerify) + `4 KB` SHA-256 transcript + `6× HMAC-SHA256` key-schedule steps.
6. **Hybrid Post-Quantum TLS 1.3 Handshake (`tls13_pq_handshake`):** `X25519` + `ML-KEM-768 encaps` + `ML-DSA-65 verify` + `4 KB` SHA-384 transcript.
7. **64 KB Encrypted TLS 1.3 Record Stream — AES-128-GCM (`ota_stream_64k_aes128gcm`):** Encrypt and authenticate **64 × 1 KB TLS 1.3 records** (`65,536 B` payload) with unique per-record 12-byte nonces, 13-byte TLS header AAD, and 16-byte tags.
8. **64 KB Encrypted TLS 1.3 Record Stream — ChaCha20-Poly1305 (`ota_stream_64k_chacha20`):** Same **64 × 1 KB** TLS 1.3 record stream using ChaCha20-Poly1305.

---

## Cross-Platform Embedded Overview (`NoxTLS-HW`)

<BenchmarkChart
  title="512 KB Firmware Verification Across All 5 Microcontrollers (NoxTLS-HW, ms)"
  subtitle="End-to-end streaming hash of 512 KB firmware image + real signature verification on live hardware"
  unit="ms"
  higherIsBetter={false}
  defaultScale="row"
  decimals={2}
  series={[
    { key: 'nrf54', label: 'nRF54L15 (CRACEN)', color: '#0ea5a4' },
    { key: 'u575', label: 'STM32U575 (HASH)', color: '#ec4899' },
    { key: 'f439', label: 'STM32F439 (CRYP+HASH)', color: '#f59e0b' },
    { key: 's31', label: 'ESP32-S31 (RV32 HW)', color: '#8b5cf6' },
    { key: 'nrf52', label: 'nRF52840 (CC310)', color: '#00aaff' },
  ]}
  data={[
    { name: '512 KB ECDSA P-256', sublabel: 'SHA-256 + ECDSA verify', nrf54: 7.64, u575: 17.76, f439: 21.05, s31: 49.43, nrf52: 94.37 },
    { name: '512 KB RSA-2048', sublabel: 'SHA-256 + RSA verify', nrf54: 7.33, u575: 12.70, f439: 14.82, s31: 45.78, nrf52: 76.85 },
    { name: '512 KB Ed25519', sublabel: 'SHA-512 + Ed25519 verify', nrf54: 7.31, u575: 284.73, f439: 284.30, s31: 44.50, nrf52: 891.02 },
    { name: '512 KB ML-DSA-65', sublabel: 'CNSA 2.0 SHA-384 + ML-DSA-65', nrf54: 14.34, u575: 295.60, f439: 297.47, s31: null, nrf52: 932.97 },
    { name: 'TLS 1.3 mTLS (P-256)', sublabel: 'Full client mTLS crypto', nrf54: 9.11, u575: 36.20, f439: 40.36, s31: 39.80, nrf52: 94.38 },
    { name: 'TLS 1.3 Hybrid PQ', sublabel: 'X25519 + ML-KEM-768 + ML-DSA-65', nrf54: 12.17, u575: 27.05, f439: 30.69, s31: null, nrf52: 90.55 },
  ]}
  note="ESP32-S31 RAM-loaded test image (429 KB HP SRAM window) omits ML-KEM/ML-DSA alongside NoxOS; nRF54L15 BA413+BA418 completes 512 KB post-quantum ML-DSA-65 boot verification in 14.34 ms."
/>

---

## 1. Nordic nRF52840 DK (64 MHz Cortex-M4F + CC310)

Isolated bare-metal ELFs, 4 KB Flash-resident firmware chunk (`< 0x00100000`), `TIMER0` @ 64 MHz CPU cycles, `VALIDATION|PASS` across all five builds.

<BenchmarkChart
  title="nRF52840 Real-World Latency: Secure Boot & TLS 1.3 Handshakes (ms)"
  subtitle="64 MHz Cortex-M4F + clean-room CC310 Bulk DMA & PKA vs reference libraries"
  unit="ms"
  higherIsBetter={false}
  defaultScale="row"
  decimals={2}
  series={[
    { key: 'noxHw', label: 'NoxTLS-HW' },
    { key: 'noxSw', label: 'NoxTLS-SW' },
    { key: 'vendorHw', label: 'Vendor HW SDK' },
    { key: 'libA', label: 'Library A (SW)' },
    { key: 'libB', label: 'Library B (SW ASM)' },
  ]}
  data={[
    { name: '512 KB ECDSA P-256', noxHw: 94.37, noxSw: 382.62, vendorHw: 148.63, libA: 1107.88, libB: 411.47 },
    { name: '512 KB RSA-2048', noxHw: 76.85, noxSw: 367.24, vendorHw: 131.20, libA: 664.54, libB: 396.49 },
    { name: '512 KB Ed25519', noxHw: 891.02, noxSw: 893.29, vendorHw: 1077.01, libA: null, libB: 1234.87 },
    { name: '512 KB ML-DSA-65', noxHw: 932.97, noxSw: 935.57, vendorHw: null, libA: null, libB: 1295.64 },
    { name: 'TLS 1.3 mTLS (P-256)', noxHw: 94.38, noxSw: 109.82, vendorHw: 121.56, libA: 1528.25, libB: 130.64 },
    { name: 'TLS 1.3 Hybrid PQ', noxHw: 90.55, noxSw: 90.93, vendorHw: null, libA: null, libB: 153.55 },
    { name: '64 KB OTA AES-GCM', noxHw: 63.15, noxSw: 118.74, vendorHw: null, libA: 178.03, libB: 178.80 },
    { name: '64 KB OTA ChaCha20', noxHw: 24.58, noxSw: 24.77, vendorHw: 53.11, libA: 49.45, libB: 42.66 },
  ]}
/>

| Scenario | NoxTLS-SW | **NoxTLS-HW** | Library A (SW) | Vendor HW SDK | Library B (SW ASM) | Nox-HW / Vendor HW | Nox-HW / Lib B |
|---|---:|---:|---:|---:|---:|---:|---:|
| **512 KB ECDSA P-256** (`hash + ver`) | 382.62 ms (`356.9 + 25.8`) | **94.37 ms** (`73.5 + 20.9`) | 1,107.88 ms (`630.3 + 477.6`) | 148.63 ms (`125.8 + 22.8`) | 411.47 ms (`384.5 + 26.9`) | **1.58x** | **4.36x** |
| **512 KB RSA-2048** (`hash + ver`) | 367.24 ms (`356.9 + 10.4`) | **76.85 ms** (`73.5 + 3.3`) | 664.54 ms (`630.3 + 34.3`) | 131.20 ms (`125.8 + 5.4`) | 396.49 ms (`384.5 + 12.0`) | **1.71x** | **5.16x** |
| **512 KB Ed25519** (`hash + ver`) | 893.29 ms (`878.3 + 15.0`) | **891.02 ms** (`876.1 + 15.0`) | N/A | 1,077.01 ms (`1,058.9 + 18.1`) | 1,234.87 ms (`1,204.0 + 30.9`) | **1.21x** | **1.39x** |
| **512 KB ML-DSA-65** (`hash + ver`) | 935.57 ms (`878.3 + 57.3`) | **932.97 ms** (`876.0 + 56.9`) | N/A | N/A | 1,295.64 ms (`1,204.0 + 91.7`) | — | **1.39x** |
| **TLS 1.3 mTLS (P-256)** | 109.82 ms | **94.38 ms** | 1,528.25 ms | 121.56 ms | 130.64 ms | **1.29x** | **1.38x** |
| **TLS 1.3 Hybrid PQ** | 90.93 ms | **90.55 ms** | N/A | N/A | 153.55 ms | — | **1.70x** |
| **64 KB OTA AES-128-GCM** | 118.74 ms (`539 KB/s`) | **63.15 ms** (`1,014 KB/s`) | 178.03 ms (`360 KB/s`) | N/A | 178.80 ms (`358 KB/s`) | — | **2.83x** |
| **64 KB OTA ChaCha20** | 24.77 ms (`2,584 KB/s`) | **24.58 ms** (`2,603 KB/s`) | 49.45 ms (`1,294 KB/s`) | 53.11 ms (`1,205 KB/s`) | 42.66 ms (`1,500 KB/s`) | **2.16x** | **1.74x** |

---

## 2. Nordic nRF54L15 DK (128 MHz Cortex-M33F + CRACEN)

Isolated Zephyr RTOS ELFs, `DWT->CYCCNT` calibrated against `GRTC`, `VALIDATION|PASS` across all four builds. CRACEN HW proof: `acquires=5681`, `cm_jobs=5577`, `cm_err=0`, `pke_cmds=77`, `pke_err=0`, `ecc_fb=0`.

<BenchmarkChart
  title="nRF54L15 Real-World Latency: Secure Boot, Handshakes & 64 KB OTA (ms)"
  subtitle="128 MHz Cortex-M33F + full clean-room CRACEN (BA411/413/417/418/414EP) vs Vendor HW SDK and Vendor SW ASM"
  unit="ms"
  higherIsBetter={false}
  defaultScale="row"
  decimals={2}
  series={[
    { key: 'noxHw', label: 'NoxTLS-HW' },
    { key: 'vendorHw', label: 'Vendor HW SDK' },
    { key: 'noxSw', label: 'NoxTLS-SW' },
    { key: 'vendorSw', label: 'Vendor SW ASM' },
  ]}
  data={[
    { name: '512 KB ECDSA P-256', noxHw: 7.64, vendorHw: 7.35, noxSw: 177.15, vendorSw: 211.04 },
    { name: '512 KB RSA-2048', noxHw: 7.33, vendorHw: 6.97, noxSw: 170.66, vendorSw: 192.13 },
    { name: '512 KB Ed25519', noxHw: 7.31, vendorHw: 7.68, noxSw: 414.48, vendorSw: 338.60 },
    { name: '512 KB ML-DSA-65', noxHw: 14.34, vendorHw: null, noxSw: 429.96, vendorSw: 351.61 },
    { name: 'TLS 1.3 mTLS (P-256)*', noxHw: 9.11, vendorHw: 7.46, noxSw: 48.05, vendorSw: 92.77 },
    { name: 'TLS 1.3 Hybrid PQ', noxHw: 12.17, vendorHw: null, noxSw: 37.56, vendorSw: 32.75 },
    { name: '64 KB OTA AES-GCM', noxHw: 2.15, vendorHw: 7.50, noxSw: 52.33, vendorSw: 127.09 },
    { name: '64 KB OTA ChaCha20', noxHw: 2.15, vendorHw: 6.30, noxSw: 16.22, vendorSw: 23.48 },
  ]}
  note="*NoxTLS-HW enables fault-injection double-check (2x blinded BA414EP point multiplications) by default on P-256 keygen + ECDH (+2.58 ms; ~6.53 ms single-pass)."
/>

| Scenario | NoxTLS-SW | **NoxTLS-HW** | Vendor HW SDK | Vendor SW ASM | Nox-HW / Vendor HW | Nox-HW / Vendor SW |
|---|---:|---:|---:|---:|---:|---:|
| **512 KB ECDSA P-256** (`hash + ver`) | 177.15 ms (`166.2 + 11.0`) | 7.64 ms (`6.38 + 1.26`) | **7.35 ms** (`6.12 + 1.22`) | 211.04 ms (`184.7 + 26.3`) | 0.96x | **27.62x** |
| **512 KB RSA-2048** (`hash + ver`) | 170.66 ms (`166.1 + 4.6`) | 7.33 ms (`6.39 + 0.94`) | **6.97 ms** (`6.12 + 0.84`) | 192.13 ms (`184.8 + 7.4`) | 0.95x | **26.20x** |
| **512 KB Ed25519** (`hash + ver`) | 414.48 ms (`407.5 + 7.0`) | **7.31 ms** (`5.90 + 1.41`) | 7.68 ms (`6.28 + 1.40`) | 338.60 ms (`331.9 + 6.6`) | **1.05x** | **46.35x** |
| **512 KB ML-DSA-65** (`hash + ver`) | 429.96 ms (`407.4 + 22.6`) | **14.34 ms** (`5.91 + 8.43`) | N/A | 351.61 ms (`332.0 + 19.6`) | — | **24.52x** |
| **TLS 1.3 mTLS (P-256)*** | 48.05 ms | 9.11 ms* | **7.46 ms** | 92.77 ms | 0.82x* | **10.18x** |
| **TLS 1.3 Hybrid PQ** | 37.56 ms | **12.17 ms** | N/A | 32.75 ms | — | **2.69x** |
| **64 KB OTA AES-128-GCM** | 52.33 ms (`1,223 KB/s`) | **2.15 ms** (`29,775 KB/s`) | 7.50 ms (`8,538 KB/s`) | 127.09 ms (`504 KB/s`) | **3.49x** | **59.13x** |
| **64 KB OTA ChaCha20** | 16.22 ms (`3,945 KB/s`) | **2.15 ms** (`29,746 KB/s`) | 6.30 ms (`10,161 KB/s`) | 23.48 ms (`2,726 KB/s`) | **2.93x** | **10.91x** |

---

## 3. Espressif ESP32-S31 + NoxOS (320 MHz RISC-V RV32)

Isolated RAM-loaded builds under NoxOS 0.2.44 (`429,056 B` HP SRAM window; 4 KB SRAM chunk streamed `128×` = 512 KB), `SYSTIMER` 16 MHz, identical `libnox_driver_lib.a` silicon for `NoxTLS-HW` and `Library A (HW ALT)`. Live HW telemetry: `NoxTLS-HW` `sha_blocks=61800, aes_ops=21129, ecc_ops=12`; `Library A (HW ALT)` `sha_blocks=49425, aes_ops=20800, ecc_ops=18, rsa_ops=3`.

<BenchmarkChart
  title="ESP32-S31 + NoxOS Real-World Latency (ms — Lower is Better)"
  subtitle="320 MHz HP RISC-V RV32 — identical libnox_driver_lib.a peripherals for NoxTLS-HW and Library A (HW ALT)"
  unit="ms"
  higherIsBetter={false}
  defaultScale="row"
  decimals={2}
  series={[
    { key: 'noxHw', label: 'NoxTLS-HW' },
    { key: 'libAHw', label: 'Library A (HW ALT)' },
    { key: 'noxSw', label: 'NoxTLS-SW' },
    { key: 'libASw', label: 'Library A (SW)' },
    { key: 'libB', label: 'Library B (SW)' },
  ]}
  data={[
    { name: '512 KB ECDSA P-256', noxHw: 49.43, libAHw: 55.07, noxSw: 112.98, libASw: 189.46, libB: 195.95 },
    { name: '512 KB RSA-2048', noxHw: 45.78, libAHw: 54.49, noxSw: 106.50, libASw: 118.78, libB: 134.11 },
    { name: '512 KB Ed25519', noxHw: 44.50, libAHw: null, noxSw: 161.11, libASw: null, libB: 185.84 },
    { name: 'TLS 1.3 mTLS (P-256)', noxHw: 39.80, libAHw: 43.82, noxSw: 52.24, libASw: 263.03, libB: 259.33 },
    { name: '64 KB OTA AES-GCM', noxHw: 20.11, libAHw: 46.53, noxSw: 24.24, libASw: 52.18, libB: 26.85 },
    { name: '64 KB OTA ChaCha20', noxHw: 8.30, libAHw: 8.97, noxSw: 8.30, libASw: 8.95, libB: 9.12 },
  ]}
  note="ML-KEM-768 / ML-DSA-65 are omitted from the 429 KB HP SRAM RAM-load window alongside NoxOS and the full classical suite."
/>

| Scenario | NoxTLS-SW | **NoxTLS-HW** | Library A (SW) | Library A (HW ALT) | Library B (SW) | Nox-HW / Lib A HW | Nox-HW / Lib B |
|---|---:|---:|---:|---:|---:|---:|---:|
| **512 KB ECDSA P-256** (`hash + ver`) | 112.98 ms (`99.9 + 13.1`) | **49.43 ms** (`39.2 + 10.3`) | 189.46 ms (`106.6 + 82.9`) | 55.07 ms (`44.9 + 10.2`) | 195.95 ms (`123.3 + 72.7`) | **1.11x** | **3.96x** |
| **512 KB RSA-2048** (`hash + ver`) | 106.50 ms (`99.9 + 6.6`) | **45.78 ms** (`39.2 + 6.6`) | 118.78 ms (`106.6 + 12.2`) | 54.49 ms (`45.0 + 9.5`) | 134.11 ms (`123.3 + 10.8`) | **1.19x** | **2.93x** |
| **512 KB Ed25519** (`hash + ver`) | 161.11 ms (`153.6 + 7.5`) | **44.50 ms** (`37.1 + 7.4`) | N/A | N/A | 185.84 ms (`177.6 + 8.2`) | — | **4.18x** |
| **TLS 1.3 mTLS (P-256)** | 52.24 ms | **39.80 ms** | 263.03 ms | 43.82 ms | 259.33 ms | **1.10x** | **6.52x** |
| **64 KB OTA AES-128-GCM** | 24.24 ms (`2,640 KB/s`) | **20.11 ms** (`3,182 KB/s`) | 52.18 ms (`1,226 KB/s`) | 46.53 ms (`1,375 KB/s`) | 26.85 ms (`2,383 KB/s`) | **2.31x** | **1.34x** |
| **64 KB OTA ChaCha20** | **8.30 ms** (`7,707 KB/s`) | **8.30 ms** (`7,703 KB/s`) | 8.95 ms (`7,147 KB/s`) | 8.97 ms (`7,130 KB/s`) | 9.12 ms (`7,011 KB/s`) | **1.08x** | **1.10x** |

---

## 4. STM32F439ZI Nucleo-144 (180 MHz Cortex-M4F + CRYP/HASH)

Isolated bare-metal ELFs, 4 KB Flash-resident chunk (`0x08xxxxxx`), `TIM2` @ 180 MHz CPU cycles, identical CRYP + HASH silicon for `NoxTLS-HW` and `Library A (HW ALT)`, `VALIDATION|PASS` across all five builds.

<BenchmarkChart
  title="STM32F439ZI Real-World Latency: Secure Boot, Handshakes & 64 KB OTA (ms)"
  subtitle="180 MHz Cortex-M4F + CRYP/HASH silicon vs Library A (HW ALT / SW) and Library B (SW ASM)"
  unit="ms"
  higherIsBetter={false}
  defaultScale="row"
  decimals={2}
  series={[
    { key: 'noxHw', label: 'NoxTLS-HW' },
    { key: 'libAHw', label: 'Library A (HW ALT)' },
    { key: 'noxSw', label: 'NoxTLS-SW' },
    { key: 'libASw', label: 'Library A (SW)' },
    { key: 'libB', label: 'Library B (SW ASM)' },
  ]}
  data={[
    { name: '512 KB ECDSA P-256', noxHw: 21.05, libAHw: 189.31, noxSw: 141.30, libASw: 438.20, libB: 158.17 },
    { name: '512 KB RSA-2048', noxHw: 14.82, libAHw: 21.74, noxSw: 135.16, libASw: 269.42, libB: 152.55 },
    { name: '512 KB Ed25519', noxHw: 284.30, libAHw: null, noxSw: 285.88, libASw: null, libB: 410.02 },
    { name: '512 KB ML-DSA-65', noxHw: 297.47, libAHw: null, noxSw: 299.05, libASw: null, libB: 429.06 },
    { name: 'TLS 1.3 mTLS (P-256)', noxHw: 40.36, libAHw: 575.89, noxSw: 42.51, libASw: 580.88, libB: 51.73 },
    { name: 'TLS 1.3 Hybrid PQ', noxHw: 30.69, libAHw: null, noxSw: 30.85, libASw: null, libB: 53.25 },
    { name: '64 KB OTA AES-GCM*', noxHw: 33.64, libAHw: 41.97, noxSw: 47.25, libASw: 71.56, libB: 76.33 },
    { name: '64 KB OTA ChaCha20', noxHw: 9.47, libAHw: 19.84, noxSw: 9.51, libASw: 19.83, libB: 16.93 },
  ]}
  note="*13-byte TLS AAD is not 16-byte aligned, so STM32F4 CRYP GCM falls back to HW AES-CTR + SW GHASH (still 1.25x faster than Library A HW ALT and 2.27x faster than Library B); ChaCha20-Poly1305 sustains 6.76 MB/s."
/>

| Scenario | NoxTLS-SW | **NoxTLS-HW** | Library A (SW) | Library A (HW ALT) | Library B (SW ASM) | Nox-HW / Lib A HW | Nox-HW / Lib B |
|---|---:|---:|---:|---:|---:|---:|---:|
| **512 KB ECDSA P-256** (`hash + ver`) | 141.30 ms (`131.5 + 9.8`) | **21.05 ms** (`11.1 + 9.9`) | 438.20 ms (`257.0 + 181.2`) | 189.31 ms (`8.8 + 180.5`) | 158.17 ms (`147.5 + 10.7`) | **8.99x** | **7.51x** |
| **512 KB RSA-2048** (`hash + ver`) | 135.16 ms (`131.5 + 3.7`) | **14.82 ms** (`11.1 + 3.7`) | 269.42 ms (`257.0 + 12.4`) | 21.74 ms (`8.8 + 12.9`) | 152.55 ms (`147.5 + 5.1`) | **1.47x** | **10.30x** |
| **512 KB Ed25519** (`hash + ver`) | 285.88 ms (`280.1 + 5.8`) | **284.30 ms** (`278.5 + 5.8`) | N/A | N/A | 410.02 ms (`398.1 + 11.9`) | — | **1.44x** |
| **512 KB ML-DSA-65** (`hash + ver`) | 299.05 ms (`280.1 + 18.9`) | **297.47 ms** (`278.5 + 18.9`) | N/A | N/A | 429.06 ms (`398.1 + 31.0`) | — | **1.44x** |
| **TLS 1.3 mTLS (P-256)** | 42.51 ms | **40.36 ms** | 580.88 ms | 575.89 ms | 51.73 ms | **14.27x** | **1.28x** |
| **TLS 1.3 Hybrid PQ** | 30.85 ms | **30.69 ms** | N/A | N/A | 53.25 ms | — | **1.74x** |
| **64 KB OTA AES-128-GCM*** | 47.25 ms (`1,354 KB/s`) | **33.64 ms** (`1,903 KB/s`) | 71.56 ms (`894 KB/s`) | 41.97 ms (`1,525 KB/s`) | 76.33 ms (`839 KB/s`) | **1.25x** | **2.27x** |
| **64 KB OTA ChaCha20** | 9.51 ms (`6,731 KB/s`) | **9.47 ms** (`6,760 KB/s`) | 19.83 ms (`3,228 KB/s`) | 19.84 ms (`3,226 KB/s`) | 16.93 ms (`3,780 KB/s`) | **2.10x** | **1.79x** |

---

## 5. STM32U575ZI-Q Nucleo-144 (160 MHz Cortex-M33F + HASH)

Isolated bare-metal ELFs, 4 KB Flash-resident chunk (`0x08xxxxxx`), `TIM2` @ 160 MHz (1:1 CPU cycles), identical RM0456 HASH peripheral (`66,032` HW blocks for `NoxTLS-HW`; `65,876` HW blocks for `Library A HW ALT`), `VALIDATION|PASS` across all five builds.

<BenchmarkChart
  title="STM32U575ZI-Q Real-World Latency: Secure Boot, Handshakes & 64 KB OTA (ms)"
  subtitle="160 MHz Cortex-M33F + RM0456 HASH silicon (no AES/PKA on U575 SKU)"
  unit="ms"
  higherIsBetter={false}
  defaultScale="row"
  decimals={2}
  series={[
    { key: 'noxHw', label: 'NoxTLS-HW' },
    { key: 'libAHw', label: 'Library A (HW ALT)' },
    { key: 'noxSw', label: 'NoxTLS-SW' },
    { key: 'libASw', label: 'Library A (SW)' },
    { key: 'libB', label: 'Library B (SW ASM)' },
  ]}
  data={[
    { name: '512 KB ECDSA P-256', noxHw: 17.76, libAHw: 181.41, noxSw: 139.45, libASw: 432.66, libB: 152.38 },
    { name: '512 KB RSA-2048', noxHw: 12.70, libAHw: 20.67, noxSw: 134.29, libASw: 271.67, libB: 146.95 },
    { name: '512 KB Ed25519', noxHw: 284.73, libAHw: null, noxSw: 285.14, libASw: null, libB: 369.52 },
    { name: '512 KB ML-DSA-65', noxHw: 295.60, libAHw: null, noxSw: 296.03, libASw: null, libB: 387.24 },
    { name: 'TLS 1.3 mTLS (P-256)', noxHw: 36.20, libAHw: 552.13, noxSw: 37.69, libASw: 553.88, libB: 43.22 },
    { name: 'TLS 1.3 Hybrid PQ', noxHw: 27.05, libAHw: null, noxSw: 27.07, libASw: null, libB: 46.83 },
    { name: '64 KB OTA AES-GCM', noxHw: 40.73, libAHw: 56.70, noxSw: 40.79, libASw: 57.05, libB: 47.84 },
    { name: '64 KB OTA ChaCha20', noxHw: 12.72, libAHw: 18.16, noxSw: 12.72, libASw: 18.15, libB: 15.24 },
  ]}
/>

| Scenario | NoxTLS-SW | **NoxTLS-HW** | Library A (SW) | Library A (HW ALT) | Library B (SW ASM) | Nox-HW / Lib A HW | Nox-HW / Lib B |
|---|---:|---:|---:|---:|---:|---:|---:|
| **512 KB ECDSA P-256** (`hash + ver`) | 139.45 ms (`130.7 + 8.8`) | **17.76 ms** (`9.1 + 8.6`) | 432.66 ms (`259.4 + 173.3`) | 181.41 ms (`8.4 + 173.0`) | 152.38 ms (`142.9 + 9.4`) | **10.22x** | **8.58x** |
| **512 KB RSA-2048** (`hash + ver`) | 134.29 ms (`130.7 + 3.6`) | **12.70 ms** (`9.1 + 3.6`) | 271.67 ms (`259.4 + 12.3`) | 20.67 ms (`8.4 + 12.3`) | 146.95 ms (`142.9 + 4.0`) | **1.63x** | **11.57x** |
| **512 KB Ed25519** (`hash + ver`) | 285.14 ms (`279.8 + 5.3`) | **284.73 ms** (`279.4 + 5.3`) | N/A | N/A | 369.52 ms (`359.5 + 10.0`) | — | **1.30x** |
| **512 KB ML-DSA-65** (`hash + ver`) | 296.03 ms (`279.8 + 16.2`) | **295.60 ms** (`279.4 + 16.2`) | N/A | N/A | 387.24 ms (`359.5 + 27.7`) | — | **1.31x** |
| **TLS 1.3 mTLS (P-256)** | 37.69 ms | **36.20 ms** | 553.88 ms | 552.13 ms | 43.22 ms | **15.25x** | **1.19x** |
| **TLS 1.3 Hybrid PQ** | 27.07 ms | **27.05 ms** | N/A | N/A | 46.83 ms | — | **1.73x** |
| **64 KB OTA AES-128-GCM** | 40.79 ms (`1,569 KB/s`) | **40.73 ms** (`1,571 KB/s`) | 57.05 ms (`1,122 KB/s`) | 56.70 ms (`1,129 KB/s`) | 47.84 ms (`1,338 KB/s`) | **1.39x** | **1.17x** |
| **64 KB OTA ChaCha20** | **12.72 ms** (`5,031 KB/s`) | **12.72 ms** (`5,030 KB/s`) | 18.15 ms (`3,526 KB/s`) | 18.16 ms (`3,525 KB/s`) | 15.24 ms (`4,199 KB/s`) | **1.43x** | **1.20x** |

---

## 6. Host x86_64 (Windows, GCC 16.1, `HW ON` & `HW OFF`)

5-run average on AMD Ryzen 9 5950X (`-O3`, MinGW GCC 16.1.0), `VALIDATION|PASS` with bit-identical digests and tamper checks. *Disclosure:* On Windows MinGW PE/COFF, `Library B`'s standalone ELF `.S` assembly backends are not active, so `Library B` executes portable C/SP code with `-O3 -mavx2` during the `HW ON` run; `NoxTLS` vs `Library A (HW ALT)` is direct AES-NI / PCLMULQDQ HW-vs-HW.

<BenchmarkChart
  title="Host x86_64 Real-World Latency — HW ON (us — Lower is Better)"
  subtitle="5-run average latency in microseconds (AES-NI, PCLMULQDQ, SHA-NI, AVX2)"
  unit="us"
  higherIsBetter={false}
  defaultScale="row"
  decimals={1}
  series={[
    { key: 'nox', label: 'NoxTLS', color: '#00aaff' },
    { key: 'libA', label: 'Library A (HW ALT)', color: '#f97316' },
    { key: 'libB', label: 'Library B', color: '#a855f7' },
  ]}
  data={[
    { name: '512 KB ECDSA P-256', nox: 438.1, libA: 2777.4, libB: 2381.1 },
    { name: '512 KB RSA-2048', nox: 306.7, libA: 1981.0, libB: 1607.8 },
    { name: '512 KB Ed25519', nox: 1000.6, libA: null, libB: 969.0 },
    { name: '512 KB ML-DSA-65', nox: 1011.5, libA: null, libB: 1091.0 },
    { name: 'TLS 1.3 mTLS (P-256)', nox: 554.3, libA: 2716.1, libB: 5197.0 },
    { name: 'TLS 1.3 Hybrid PQ', nox: 203.2, libA: null, libB: 169.0 },
    { name: '64 KB OTA AES-GCM', nox: 54.2, libA: 247.5, libB: 395.2 },
    { name: '64 KB OTA ChaCha20', nox: 57.3, libA: 197.2, libB: 162.4 },
  ]}
  note="On Host x86_64 HW ON, Library B leads slightly on 512 KB Ed25519 (0.97x) and TLS 1.3 Hybrid PQ (0.83x)."
/>

| Scenario | NoxTLS (`HW ON`) | Library A (`HW ALT`) | Library B* (`HW ON`) | NoxTLS (`HW OFF`) | Library A (`HW OFF`) | Library B (`HW OFF`) |
|---|---:|---:|---:|---:|---:|---:|
| **512 KB ECDSA P-256** | **438.1 us** (`2,288/s`) | 2,777.4 us (`362/s`) | 2,381.1 us (`423/s`) | **1,672.1 us** | 2,677.5 us | 2,413.2 us |
| **512 KB RSA-2048** | **306.7 us** (`3,262/s`) | 1,981.0 us (`508/s`) | 1,607.8 us (`624/s`) | **1,553.5 us** | 1,862.1 us | 1,785.8 us |
| **512 KB Ed25519** | 1,000.6 us (`1,024/s`) | N/A | **969.0 us** (`1,045/s`) | 1,028.2 us | N/A | **1,008.8 us** |
| **512 KB ML-DSA-65** | **1,011.5 us** (`991/s`) | N/A | 1,091.0 us (`935/s`) | 1,131.8 us | N/A | **973.5 us** |
| **TLS 1.3 mTLS (P-256)** | **554.3 us** (`1,808/s`) | 2,716.1 us (`370/s`) | 5,197.0 us (`194/s`) | **561.9 us** | 2,729.0 us | 5,019.3 us |
| **TLS 1.3 Hybrid PQ** | 203.2 us (`4,925/s`) | N/A | **169.0 us** (`5,938/s`) | 248.3 us | N/A | **201.4 us** |
| **64 KB OTA AES-128-GCM** | **54.2 us** (`1,165 MB/s`) | 247.5 us (`253 MB/s`) | 395.2 us (`159 MB/s`) | **374.5 us** (`167 MB/s`) | 513.0 us (`122 MB/s`) | 411.2 us (`152 MB/s`) |
| **64 KB OTA ChaCha20** | **57.3 us** (`1,097 MB/s`) | 197.2 us (`318 MB/s`) | 162.4 us (`385 MB/s`) | **88.4 us** (`713 MB/s`) | 204.3 us (`307 MB/s`) | 168.4 us (`375 MB/s`) |

## Engineering Observations from End-to-End Testing

- **Hybrid Post-Quantum TLS 1.3 is faster than classical P-256 mTLS on Cortex-M:** On nRF52840 (`90.55 ms` vs `94.38 ms`), STM32F439ZI (`30.69 ms` vs `40.36 ms`), and STM32U575ZI-Q (`27.05 ms` vs `36.20 ms`), a Hybrid PQ TLS 1.3 handshake (`X25519 + ML-KEM-768 + ML-DSA-65`) runs faster in pure Cortex-M software than classical P-256 mutual-auth TLS 1.3.
- **CRACEN `BA413` + `BA418` makes post-quantum boot instantaneous on nRF54L15:** Verifying a 512 KB firmware image with SHA-384 + ML-DSA-65 drops from `351.61 ms` (`Vendor SW ASM`) to **`14.34 ms`** (`24.52x` faster) using NoxTLS's clean-room CRACEN drivers.
- **Real 13-byte TLS AAD behavior on STM32F439:** Unlike zero-AAD microbenchmarks (`31.8 MB/s`), real 13-byte TLS 1.3 AAD is not 16-byte aligned and triggers the alignment guard in `noxtls_stm32_gcm_core.c`, routing through HW AES-CTR + SW GHASH (`1.90 MB/s`, still `1.25x` faster than `Library A HW ALT` and `2.27x` faster than `Library B`). On STM32F439, `ChaCha20-Poly1305` sustains **`6.76 MB/s`** (`9.47 ms` for 64 KB) with full 13-byte TLS AAD.

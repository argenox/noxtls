---
sidebar_position: 7
title: Host x86_64 (SW & HW)
description: "Verified Host x86_64 (Windows, GCC 16.1) 5-run cryptographic benchmarks of NoxTLS 0.5.50 in pure software and hardware-accelerated (AES-NI, SHA-NI, PCLMULQDQ, AVX2) modes vs anonymized reference libraries."
keywords:
  - noxtls
  - x86_64
  - aes-ni
  - sha-ni
  - avx2
  - benchmarks
---

import BenchmarkChart from '@site/src/components/BenchmarkChart';

# Host x86_64 (Software & Hardware-Accelerated)

5-run average (with min–max spread) benchmarks on **Host x86_64 (Windows, MSYS2 GCC 16.1.0)** comparing **NoxTLS 0.5.50** against **`Library A`** and **`Library B`** in both **Software-Only (`HW OFF`)** and **Hardware-Accelerated (`HW ON`)** builds.

## Test Conditions & Apples-to-Apples Disclosure

| Parameter | Value |
|---|---|
| Host Environment | x86_64 Windows workstation, MSYS2 GCC 16.1.0, Release build, 5 independent runs per metric (avg and min–max reported) |
| `HW OFF` Configuration | `NOXTLS_COMPARE_HW_ACCEL=OFF` — pure C software across `NoxTLS`, `Library A (SW)`, and `Library B (SW)` |
| `HW ON` Configuration | `NoxTLS` with `AES-NI`, `PCLMULQDQ`, `SHA-NI`, and `AVX2` enabled; `Library A (HW ALT)` with `AES-NI` and `PCLMULQDQ` enabled |
| **Important `Library B` Windows PE/COFF Disclosure** | On Windows PE/COFF (MinGW GCC), `Library B`'s hand-written x86_64 ELF `.S` assembly backends (AES-NI / AVX2 / SHA-NI) are not active in this build, so `Library B` executes its portable C/SP paths during the `HW ON` run. Treat the `NoxTLS / Library A` column as true HW-vs-HW for AES/GCM, and do **not** interpret the `10x+` AES-GCM ratio over `Library B` as HW-vs-HW against `Library B`'s Linux ELF assembly. |

## 1. Host x86_64 — Hardware Acceleration ON (`AES-NI`, `SHA-NI`, `PCLMULQDQ`, `AVX2`)

<BenchmarkChart
  title="Host x86_64 Symmetric, AEAD & Hash Throughput (HW ON, MB/s)"
  subtitle="5-run average throughput (Windows, GCC 16.1) — AES-NI, PCLMULQDQ, SHA-NI, AVX2"
  unit="MB/s"
  higherIsBetter={true}
  defaultScale="linear"
  series={[
    { key: 'nox', label: 'NoxTLS', color: '#00aaff' },
    { key: 'libA', label: 'Library A (HW ALT)', color: '#f97316' },
    { key: 'libB', label: 'Library B', color: '#a855f7' },
  ]}
  data={[
    { name: 'SHA-256 (64KB)', nox: 1876.9, libA: 284.0, libB: 345.9 },
    { name: 'AES-128-GCM (64KB)', nox: 1742.2, libA: 357.0, libB: 162.5 },
    { name: 'AES-256-GCM (64KB)', nox: 1634.7, libA: 317.3, libB: 141.5 },
    { name: 'ChaCha20-Poly1305 (64KB)', nox: 1432.4, libA: 360.5, libB: 416.9 },
    { name: 'AES-128-CTR (64KB)', nox: 1394.4, libA: 952.5, libB: 311.3 },
    { name: 'HMAC-SHA256 (1KB)', nox: 1239.6, libA: 211.5, libB: 267.0 },
    { name: 'CTR-DRBG (1KB)', nox: 1076.1, libA: 631.1, libB: 136.1 },
    { name: 'AES-128-CBC (64KB)', nox: 985.4, libA: 865.3, libB: 328.5 },
    { name: 'AES-128-CMAC (1KB)', nox: 877.3, libA: 661.5, libB: 270.6 },
    { name: 'SHA-512 (64KB)', nox: 440.5, libA: 464.7, libB: 550.4 },
    { name: 'SHA3-256 (64KB)', nox: 387.6, libA: 170.7, libB: 431.7 },
  ]}
  note="*Library B runs portable C/SP paths on Windows MinGW PE/COFF (ELF .S assembly not active); see disclosure above."
/>

<BenchmarkChart
  title="Host x86_64 Public Key & PQC Throughput (HW ON, ops/s — Higher is Better)"
  subtitle="5-run average operations per second on Desktop x86_64"
  unit="ops/s"
  higherIsBetter={true}
  defaultScale="row"
  series={[
    { key: 'nox', label: 'NoxTLS', color: '#00aaff' },
    { key: 'libA', label: 'Library A (HW ALT)', color: '#f97316' },
    { key: 'libB', label: 'Library B', color: '#a855f7' },
  ]}
  data={[
    { name: 'ECC P-256 keygen', nox: 16673, libA: 4869, libB: 946 },
    { name: 'ECDH P-256', nox: 6383, libA: 1800, libB: 809 },
    { name: 'ECDSA P-256 sign', nox: 12531, libA: 4012, libB: 944 },
    { name: 'ECDSA P-256 verify', nox: 6041, libA: 1181, libB: 1371 },
    { name: 'ECC P-384 keygen', nox: 7107, libA: 2426, libB: 342 },
    { name: 'ECDSA P-384 verify', nox: 2648, libA: 591, libB: 542 },
    { name: 'X25519', nox: 20247, libA: 2153, libB: 15884 },
    { name: 'Ed25519 sign', nox: 42506, libA: null, libB: 49941 },
    { name: 'RSA-2048 sign', nox: 700, libA: 439, libB: 172 },
    { name: 'RSA-2048 verify', nox: 25066, libA: 14848, libB: 12209 },
    { name: 'ML-KEM-768 keygen', nox: 19194, libA: null, libB: 52531 },
  ]}
/>

| Metric | Unit | NoxTLS avg (min–max) | Library A (HW ALT) avg (min–max) | Library B* avg (min–max) | Nox / Lib A | Nox / Lib B* |
|---|---|---:|---:|---:|---:|---:|
| SHA-256 (64B) | MB/s | **644.51** (518.40–679.81) | 127.23 (98.67–135.85) | 164.46 (161.53–165.62) | **5.07x** | **3.92x** |
| SHA-256 (64KB) | MB/s | **1,876.94** (1,870.69–1,884.79) | 283.97 (247.02–303.35) | 345.88 (319.45–355.97) | **6.61x** | **5.43x** |
| SHA-384 (64B) | MB/s | 188.40 (183.42–192.90) | 204.65 (200.84–206.23) | **283.32** (281.29–284.66) | 0.92x | 0.66x |
| SHA-384 (64KB) | MB/s | 410.02 (382.13–436.24) | 449.76 (357.29–485.94) | **593.49** (581.52–605.58) | 0.91x | 0.69x |
| SHA-512 (64B) | MB/s | 179.00 (131.89–191.98) | 196.67 (162.73–210.48) | **242.60** (196.00–256.61) | 0.91x | 0.74x |
| SHA-512 (64KB) | MB/s | 440.48 (434.55–444.77) | 464.72 (412.35–483.72) | **550.40** (426.97–596.59) | 0.95x | 0.80x |
| SHA3-256 (64KB) | MB/s | 387.56 (301.29–427.99) | 170.72 (149.47–182.27) | **431.73** (373.15–465.98) | **2.27x** | 0.90x |
| HMAC-SHA256 (1KB) | MB/s | **1,239.55** (1,223.24–1,252.35) | 211.48 (164.80–224.22) | 267.03 (239.29–277.51) | **5.86x** | **4.64x** |
| CTR-DRBG (32B) | MB/s | 152.13 (109.03–182.68) | **174.25** (149.39–192.53) | 39.27 (31.62–44.35) | 0.87x | **3.87x** |
| CTR-DRBG (1KB) | MB/s | **1,076.08** (905.80–1,232.29) | 631.07 (610.87–647.46) | 136.07 (118.14–141.23) | **1.71x** | **7.91x** |
| AES-128-ECB (16B) | ops/s | 16,059,950 | **44,252,428** | 11,853,047 | 0.36x | **1.35x** |
| AES-128-CBC (64KB) | MB/s | **985.43** (952.44–1,003.95) | 865.33 (863.60–867.21) | 328.48 (307.50–341.76) | **1.14x** | **3.00x** |
| AES-128-CTR (64KB) | MB/s | **1,394.35** (1,304.53–1,435.49) | 952.53 (900.24–972.94) | 311.31 (291.53–323.70) | **1.46x** | **4.48x** |
| AES-128-GCM (64KB) | MB/s | **1,742.16** (1,664.59–1,769.91) | 356.96 (333.22–364.14) | 162.47 (137.45–171.18) | **4.88x** | **10.72x*** |
| AES-256-GCM (64KB) | MB/s | **1,634.71** (1,596.81–1,662.86) | 317.34 (290.82–330.28) | 141.46 (132.03–148.08) | **5.15x** | **11.56x*** |
| AES-128-CCM (1KB) | MB/s | **589.31** (588.76–590.32) | 424.44 (342.06–451.98) | 153.76 (147.11–156.61) | **1.39x** | **3.83x** |
| AES-128-CMAC (1KB) | MB/s | **877.26** (819.00–925.50) | 661.52 (571.76–713.52) | 270.59 (226.63–288.02) | **1.33x** | **3.24x** |
| ChaCha20-Poly1305 (64KB) | MB/s | **1,432.40** (1,298.17–1,506.59) | 360.52 (354.66–365.13) | 416.88 (398.41–430.28) | **3.97x** | **3.44x** |
| ECC P-256 keygen | ops/s | **16,673.4** | 4,868.6 | 946.4 | **3.42x** | **17.62x** |
| ECDH P-256 | ops/s | **6,382.8** | 1,799.9 | 808.7 | **3.55x** | **7.89x** |
| ECDSA P-256 sign | ops/s | **12,531.3** | 4,011.9 | 943.6 | **3.12x** | **13.28x** |
| ECDSA P-256 verify | ops/s | **6,040.5** | 1,180.8 | 1,370.5 | **5.12x** | **4.41x** |
| ECC P-384 keygen | ops/s | **7,106.8** | 2,425.8 | 342.2 | **2.93x** | **20.77x** |
| ECDH P-384 | ops/s | **2,600.0** | 891.1 | 342.6 | **2.92x** | **7.59x** |
| ECDSA P-384 sign | ops/s | **5,486.9** | 1,901.7 | 347.9 | **2.89x** | **15.77x** |
| ECDSA P-384 verify | ops/s | **2,647.5** | 590.7 | 541.5 | **4.48x** | **4.89x** |
| X25519 | ops/s | **20,247.4** | 2,153.0 | 15,884.3 | **9.40x** | **1.27x** |
| Ed25519 sign | ops/s | 42,505.9 | — | **49,940.6** | — | 0.85x |
| Ed25519 verify | ops/s | 15,542.1 | — | **16,142.3** | — | 0.96x |
| RSA-2048 sign | ops/s | **700.1** | 439.1 | 171.9 | **1.59x** | **4.07x** |
| RSA-2048 verify | ops/s | **25,065.7** | 14,848.4 | 12,209.2 | **1.69x** | **2.05x** |
| ML-KEM-768 keygen | ops/s | 19,193.8 | — | **52,531.4** | — | 0.37x |
| ML-KEM-768 encaps | ops/s | 18,139.7 | — | **47,178.9** | — | 0.38x |
| ML-KEM-768 decaps | ops/s | 14,350.7 | — | **35,562.9** | — | 0.40x |
| ML-DSA-65 sign | ops/s | 931.8 | — | — | — | — |
| ML-DSA-65 verify | ops/s | 7,539.6 | — | — | — | — |

## 2. Host x86_64 — Pure Software Only (`HW OFF`)

| Metric | Unit | NoxTLS avg (min–max) | Library A (SW) avg (min–max) | Library B (SW) avg (min–max) | Nox / Lib A | Nox / Lib B |
|---|---|---:|---:|---:|---:|---:|
| SHA-256 (64B) | MB/s | **118.92** (87.71–149.54) | 94.52 (58.35–124.64) | 110.26 (74.04–137.61) | **1.26x** | **1.08x** |
| SHA-256 (64KB) | MB/s | 256.38 (201.44–302.36) | 225.07 (166.22–274.66) | **270.48** (215.27–305.84) | **1.14x** | 0.95x |
| SHA-384 (64B) | MB/s | 159.70 (104.92–196.89) | 182.08 (145.84–209.42) | **210.22** (166.89–268.89) | 0.88x | 0.76x |
| SHA-384 (64KB) | MB/s | 319.46 (278.07–353.49) | 389.35 (328.00–463.47) | **417.43** (282.73–598.22) | 0.82x | 0.77x |
| SHA-512 (64B) | MB/s | 129.24 (101.93–192.53) | 160.55 (132.70–210.97) | **162.64** (125.30–252.33) | 0.80x | 0.79x |
| SHA-512 (64KB) | MB/s | 293.28 (251.00–345.48) | 345.96 (308.23–388.80) | **414.54** (327.49–548.75) | 0.85x | 0.71x |
| SHA3-256 (64KB) | MB/s | 299.82 (244.46–396.61) | 145.79 (122.34–177.66) | **341.84** (263.53–410.17) | **2.06x** | 0.88x |
| HMAC-SHA256 (1KB) | MB/s | **188.87** (143.70–267.74) | 148.04 (116.14–207.97) | 183.72 (91.83–251.45) | **1.28x** | **1.03x** |
| CTR-DRBG (32B) | MB/s | 46.65 (33.85–61.32) | **55.28** (48.79–65.51) | 34.62 (28.57–39.68) | 0.84x | **1.35x** |
| CTR-DRBG (1KB) | MB/s | 160.05 (132.31–189.61) | **162.04** (139.93–190.77) | 103.50 (87.70–130.59) | 0.99x | **1.55x** |
| AES-128-ECB (16B) | ops/s | 5,025,224 | 8,727,689 | **9,837,726** | 0.58x | 0.51x |
| AES-128-CBC (64KB) | MB/s | 226.37 (189.95–239.81) | 212.73 (188.74–235.88) | **282.60** (255.05–335.94) | **1.06x** | 0.80x |
| AES-128-CTR (64KB) | MB/s | 233.40 (201.78–271.63) | 211.16 (173.08–246.94) | **283.74** (238.72–315.61) | **1.11x** | 0.82x |
| AES-128-GCM (64KB) | MB/s | 137.76 (126.12–157.76) | 109.37 (96.75–129.14) | **148.86** (122.53–169.86) | **1.26x** | 0.93x |
| AES-256-GCM (64KB) | MB/s | 113.92 (93.88–138.06) | 91.30 (82.29–96.28) | **118.82** (106.83–139.09) | **1.25x** | 0.96x |
| AES-128-CCM (1KB) | MB/s | 114.29 (92.03–126.92) | 83.64 (70.48–106.52) | **127.83** (114.88–143.89) | **1.37x** | 0.89x |
| AES-128-CMAC (1KB) | MB/s | 190.89 (173.25–227.92) | 178.29 (161.54–211.08) | **242.87** (224.07–296.87) | **1.07x** | 0.79x |
| ChaCha20-Poly1305 (64KB) | MB/s | **851.47** (798.76–928.56) | 308.69 (283.59–360.86) | 415.00 (343.59–467.37) | **2.76x** | **2.05x** |
| ECC P-256 keygen | ops/s | **13,637.8** | 4,256.8 | 779.3 | **3.20x** | **17.50x** |
| ECDH P-256 | ops/s | **5,833.9** | 1,474.9 | 768.0 | **3.96x** | **7.60x** |
| ECDSA P-256 sign | ops/s | **11,163.6** | 3,425.9 | 759.7 | **3.26x** | **14.69x** |
| ECDSA P-256 verify | ops/s | **5,418.3** | 1,023.8 | 1,155.9 | **5.29x** | **4.69x** |
| ECC P-384 keygen | ops/s | **6,319.5** | 2,159.0 | 261.0 | **2.93x** | **24.21x** |
| ECDH P-384 | ops/s | **2,181.4** | 718.3 | 277.6 | **3.04x** | **7.86x** |
| ECDSA P-384 sign | ops/s | **4,504.8** | 1,790.1 | 271.9 | **2.52x** | **16.57x** |
| ECDSA P-384 verify | ops/s | **2,104.8** | 452.8 | 452.0 | **4.65x** | **4.66x** |
| X25519 | ops/s | **15,894.4** | 1,597.4 | 13,128.4 | **9.95x** | **1.21x** |
| Ed25519 sign | ops/s | 35,906.6 | — | **36,708.5** | — | 0.98x |
| Ed25519 verify | ops/s | **14,331.6** | — | 11,048.7 | — | **1.30x** |
| RSA-2048 sign | ops/s | **573.8** | 380.7 | 137.0 | **1.51x** | **4.19x** |
| RSA-2048 verify | ops/s | **22,945.1** | 13,018.4 | 9,348.9 | **1.76x** | **2.45x** |
| ML-KEM-768 keygen | ops/s | 15,530.4 | — | **30,708.5** | — | 0.51x |
| ML-KEM-768 encaps | ops/s | 14,881.3 | — | **25,008.7** | — | 0.60x |
| ML-KEM-768 decaps | ops/s | 11,426.2 | — | **19,019.6** | — | 0.60x |
| ML-DSA-65 sign | ops/s | 732.8 | — | — | — | — |
| ML-DSA-65 verify | ops/s | 6,664.9 | — | — | — | — |

## 3. Host x86_64 — Real-World Application Scenarios (512 KB Firmware Verify, TLS 1.3 & 64 KB OTA)

5-run average end-to-end workloads on the same Windows x86_64 workstation (GCC 16.1, `-O3`, `VALIDATION|PASS` with bit-identical digests and tamper checks — see [Real-World Scenarios](./real-world.md) for cross-platform comparisons):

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
  note="*Library B runs portable C/SP code with -O3 -mavx2 on Windows MinGW PE/COFF (ELF .S assembly not active)."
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

## Engineering Notes & Disclosures

- **Where NoxTLS excels on x86_64:** Hardware-accelerated SHA-256 (**1,877 MB/s**, **6.61×** `Library A`), AES-128/256-GCM (**1,742 / 1,635 MB/s**, **4.88×–5.15×** `Library A`), ChaCha20-Poly1305 (**1,432 MB/s**, **3.97×** `Library A`), HMAC-SHA256 (**1,240 MB/s**, **5.86×** `Library A`), CTR-DRBG 1KB (**1,076 MB/s**, **1.71×** `Library A`), and all ECC P-256/P-384, X25519, and RSA-2048 operations (**1.51×–9.95×** `Library A`).
- **Where reference libraries lead on x86_64:**
  - `AES-128-ECB (16B)`: `Library A (HW ALT)` (`44.25M` ops/s) and `Library B (SW)` (`9.84M` ops/s) have lower single-block wrapper overhead than NoxTLS (`16.06M` HW / `5.03M` SW).
  - `SHA-384` / `SHA-512`: `Library A` and `Library B` lead by 5%–34% on 64-bit x86_64 (`0.66×–0.95×`).
  - `ML-KEM-768` on x86_64: `Library B` runs host-tuned x86_64 lattice code (`0.37×–0.60×` vs NoxTLS's portable C x86_64 path; note that on Cortex-M4/M33 microcontrollers, NoxTLS's DSP ASM leads `Library B` by **1.16×–1.29×**).
  - `Ed25519` (`HW ON`): `Library B` edges ahead (`0.85×` sign / `0.96×` verify).
  - Pure-SW 64KB AES modes (`HW OFF`): `Library B`'s 64-bit x86_64 T-table path leads NoxTLS's portable SW path by 4%–21% (`0.79×–0.96×`), while NoxTLS leads `Library A (SW)` across all 6 multi-block AES modes (`1.06×–1.37×`).

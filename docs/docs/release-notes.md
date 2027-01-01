---
sidebar_position: 8
title: Release Notes
---

# Release Notes

This page describes changes, fixes, and known issues for **NoxTLS 0.5.50**. For security advisories and hardening details in this release, see [Security Fixes](./security-fixes.md).

For source and binary artifacts, see [Releases on GitHub](https://github.com/argenox/noxtls/releases).

Use the **version dropdown** in the navbar to view docs (and release notes) for other versions.

---

## 0.5.50

**Release date:** 2026-12-31

### Changes

- Symmetric, AEAD, hash & DRBG optimizations (SW + HW): added Thumb-2 assembly cores for AES encrypt/decrypt (NOXTLS_AES_ASM), circular-buffer load-use-scheduled SHA-256 (NOXTLS_SHA256_ASM, -192 B stack), SHA-512 (NOXTLS_SHA512_ASM), bit-interleaved lazy-rotation SHA-3/Keccak-f[1600] (NOXTLS_SHA3_KECCAK_ASM), delayed-rotate ChaCha20 (NOXTLS_CHACHA20_ASM), and UMAAL Poly1305 (NOXTLS_POLY1305_ASM); added byte-step 4-bit GHASH (NOXTLS_GCM_TABLE_BYTE_STEP), 32-bit Keccak/SHA-512 paths for RV32, ARMv8 AES CE on non-Apple AArch64 (Cortex-A53+), ARMv7-A NEON ChaCha20 on Cortex-A9, x86_64 AES-NI/SHA-NI/PCLMULQDQ/AVX2 paths, and batched / single-shot HW AES-ECB CTR-DRBG.
- Classical PKC & PQC optimizations: added Pornin 29-bit batched binary GCD for 32-bit-limb bignum inversion (lifting Cortex-M33/M4 RSA-2048 sign by 1.21x); added Cortex-M4/M33 Thumb-2 UMAAL Montgomery kernels for secp256r1 and secp384r1 (NOXTLS_ECC_P256_FAST/_ASM, NOXTLS_ECC_P384_FAST/_ASM) with Bernstein-Yang divsteps29 inversion, Meloni co-Z odd-multiple tables, and wNAF-7/wNAF-6 generator tables; added 4-row tiled UMAAL Montgomery RSA/DH kernels (NOXTLS_BN_UMAAL); optimized ARMv7E-M packed-field X25519/Ed25519; added Thumb-2 DSP packed 2x16-bit ML-KEM kernels (NOXTLS_MLKEM_ARM_DSP_ASM) and merged-layer Thumb-2 NTT/SMLAL dot-product plus signing cache levels 0/1/2 (NOXTLS_MLDSA_SIGN_CACHE) for ML-DSA.
- Clean-room hardware accelerator drivers & platform port upgrades: expanded Nordic CC310/CC312 clean-room drivers with bulk DMA AES/SHA-256 + PKA RSA-2048 CRT (blinded + Bellcore fault-checked) + PKA Jacobian P-256/P-384; expanded Nordic nRF54L15 CRACEN with BA411 CMAC, BA417 ChaCha20-Poly1305, BA413 HW-padded SHA-2 & single-job HMAC, BA418 HW SHA-3/Keccak (also accelerating ML-KEM & ML-DSA), and full BA414EP PKE (P-256/P-384/X25519/Ed25519/RSA); added 2-block FIFO-pipelined CRYP with HW DATATYPE_8B byte-swap, leaf 16B ECB, single-shot HW CTR-DRBG, and native HASH_CR.MODE=1 HMAC for STM32F2/F4/F7/H7; added clean-room STM32U5 RM0456 HASH SHA-224/256 driver; added ESP32-S31 smart-dispatch (fixed-base ECC, ECDSA sign, small-exponent RSA) alongside 4096-bit RSA/MPI PKA and 16-block batched HW CTR-DRBG; upgraded ESP-IDF v5.5.1 / v6.0.1 (TF-PSA-Crypto) ports with 4096-bit RSA/MPI, DMA AES-CBC/CTR/ECB (NOXTLS_PORT_AES_MODE_ACCEL), SHA-384/512 (NOXTLS_PORT_SHA512_ACCEL), P-384 ECC, and hardware ECDSA verify.
- Added TLS 1.2 / DTLS 1.2 client_certificate_type negotiation (RFC 7250) so servers accept pinned client Raw Public Keys (#222, #343).
- Added NOXTLS_PROFILE_CNSA2_TLS13 to ESP-IDF and Zephyr Kconfig, added esp32s31 and noxtls_sha3 to the ESP-IDF component port, added optional vendor targets (noxtls_nrf54, noxtls_efr32, noxtls_stm32wb, noxtls_atecc608) and NOXTLS_NRF52840_CC310_ECC to the Zephyr port, and added C++ extern "C" guards to nine public TLS, ESP-IDF, and STM32 headers.
- Expanded unit test, variant, white-box, and gcov/gcovr coverage infrastructure (scripts/run_coverage.py, ut/cc31x_pka, ut/esp32s31, QEMU Cortex-M4/M3 suites) and published modular per-platform 0.5.50 benchmarks (docs/docs/benchmarks/) and MISRA C:2025 Dir 4.3 ASM deviation records (misra/analysis-notes.md).
- Added continuous security verification CI gates: Clang ASan + UBSan + LSan across the full 589-test CTest suite, 8 coverage-guided libFuzzer targets with 45 seed corpora (tests/fuzz/), Valgrind TIMECOP / ctgrind taint verification across 14 cryptographic test cases, and dudect Welch's t-test statistical timing checks (tests/ct/).
- Added CycloneDX 1.5 SBOM generation (scripts/generate_sbom.py) and SHA256SUMS.txt checksum verification to release builds, updated SECURITY.md, fixed CMake find_package(NoxTLS) and pkg-config SDK installs, and updated the standalone ESP-IDF component manifest to ^0.5.50.

### Fixed / Resolved

- Hardened constant-time ECC, ECDH, ECDSA, and bignum paths surfaced by Valgrind TIMECOP: made noxtls_bn_is_zero() and noxtls_bn_is_one() branchless full-buffer scans, replaced the secret-dependent k >= n branch in ecc_scalar_recode_fixed() with zero-heap public-shift CT subtractions, switched P-384/P-521 ecc_jpoint_to_affine() to branchless Fermat inversion, replaced the early-exit loop in noxtls_ecdh_compute_shared_secret_ex() with a full-buffer scan, replaced variable-time binary GCD on secret ECDSA nonces with constant-time Fermat inversion (p256_scalar_inv_mod_ct and low-heap ecdsa_bn_mod_inv_fermat_ct) alongside DRBG blinding, and switched non-P-256 r = kG.x mod n to noxtls_bn_mod_ct().
- Fixed single-block AES-ECB duplicate accelerator port-hook invocation and missing output zeroization on port error in noxtls_aes_ecb.c.
- Fixed nRF54L15 CRACEN small-op regressions and bounce-buffer wipe overhead (added NOXTLS_NRF54_CONFIG_AES_MIN_BYTES and NOXTLS_NRF54_CONFIG_SHA256_MIN_BLOCKS thresholds and exact used-byte bounce wiping) and fixed Zephyr CMake detection of fe25519 ARMv7E-M assembly when added inside find_package(Zephyr).
- Fixed five STM32F4 CRYP/HASH hardware bugs: write-only CRYP_K0LR probe that silently disabled CRYP on STM32F2/F4/F7/H7, missing ALGOMODE=7 key preparation before AES-ECB/CBC decryption, per-call RCC_AHB2RSTR reset in GCM, software-only STM32 HASH stub, and root vendor/st include shadowing.
- Fixed STM32U5 non-AES SKU detection (STM32U575xx HASH-only without AES/PKA), sha256 autoconfig include, and NOXTLS_PORT_AES_ACCEL bypass on non-AES STM32 SKUs.
- TLS 1.3 client resumption no longer emits the early_data (42) extension when the stored NewSessionTicket did not advertise max_early_data_size > 0 (RFC 8446 Section 4.2.10), fixing OpenSSL 3.x resumption interoperability.
- DTLS 1.3 servers now validate the cookie and send HelloRetryRequest before verifying PSK binders, preventing premature PSK failures prior to cookie exchange.
- Added constant-time value barriers (falcon_ct_barrier_u64/u32) in Falcon floating-point conversion and comparison helpers to stay branch-free on Arm GNU 14.2 and GCC 15+ Cortex-M0+.
- Fixed NOXTLS_AES_ROM_TABLES Kconfig defaults so non-Thumb-2 targets (ESP32, Cortex-M0+, RISC-V) keep AES tables in ROM/flash by default.
- Completed hardware accelerator mutual-exclusion and boolean validation checks in noxtls_check_config.h for ESP32-S31, EFR32xG2x, and STM32WB.
- Resolved all post-Phase-2 CodeNox MISRA C:2025 conclusive Required findings (-207 net vs 0.5.0), Cppcheck exhaustive findings (exit 0 across all matrices), Clang-Tidy issues (0 errors), and ESP32-S31 heap-full test linking.

### Known issues / Open

- No PKCS#11 or TPM reference backend for the crypto provider yet.
- Continuous libFuzzer + ASan/UBSan smoke fuzzing runs in CI (tests/fuzz/); public OSS-Fuzz onboarding is planned.
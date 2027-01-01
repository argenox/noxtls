---
title: Security Fixes
description: "Security fixes and cryptographic hardening in NoxTLS 0.5.50: severity, affected APIs and configurations, impact, and upgrade actions."
---

# Security Fixes in NoxTLS 0.5.50

This page documents the security fixes and cryptographic hardening included in **NoxTLS 0.5.50**. Use it to evaluate upgrade impact alongside the [Release Notes](./release-notes.md).

NoxTLS 0.5.50 addresses **6 security and protocol hardening fixes** (three rated Medium, three rated Low) and includes **broad cryptographic, constant-time, hardware-driver, and MISRA C:2025 safety hardening** across 155 translation units.

No CVE identifiers have been assigned to these issues. To report a suspected vulnerability, see [Security Reporting](./security-reporting.md). For historical advisories from earlier releases, see [Security Fixes in 0.3.0](./security-fixes-0.3.0.md).

## Summary

| Severity | Issue | Scope | Action when upgrading |
| --- | --- | --- | --- |
| Medium | [Constant-time hardening in bignum, ECC, ECDH, and ECDSA](#constant-time-hardening-in-bignum-ecc-ecdh-and-ecdsa) | Software NIST ECC (P-256/P-384/P-521) ECDH/ECDSA and bignum helpers | None (eliminates secret-dependent branches verified under Valgrind TIMECOP) |
| Medium | [DTLS 1.3 PSK binder evaluated before cookie validation](#dtls-13-psk-binder-evaluated-before-cookie-validation) | DTLS 1.3 servers with PSK enabled | None (stricter anti-amplification order) |
| Medium | [Falcon floating-point conversion and comparison branch hardening](#falcon-floating-point-conversion-and-comparison-branch-hardening) | Falcon builds on Arm GNU 14.2 / GCC 15+ (especially Cortex-M0+) | None |
| Low | [Single-block AES-ECB duplicate accelerator hook and error-path zeroization](#single-block-aes-ecb-duplicate-accelerator-hook-and-error-path-zeroization) | Builds using custom AES-ECB hardware accelerator hooks | None |
| Low | [TLS 1.3 resumption emitted `early_data` without ticket opt-in](#tls-13-resumption-emitted-early_data-without-ticket-opt-in) | TLS 1.3 clients resuming from a `NewSessionTicket` | None (improves RFC 8446 / OpenSSL 3.x interop) |
| Low | [X.509 certificate CLI signed-overflow on LLP64 platforms](#x509-certificate-cli-signed-overflow-on-llp64-platforms) | `noxtls-cert` / `noxtls cert` with explicit `-I der` or `-I pem` on Windows / 32-bit `long` | None |

---

## Medium

### Constant-time hardening in bignum, ECC, ECDH, and ECDSA

- **Severity:** Medium (defense-in-depth timing side-channel hardening).
- **Affected:** Software NIST ECC (P-256, P-384, P-521) scalar multiplication, ECDH shared-secret checks, ECDSA signing, and bignum zero/one predicates.
- **Impact:** Automated Valgrind TIMECOP / ctgrind taint analysis identified secret-dependent control flow in several helper paths: early-exit byte loops in `noxtls_bn_is_zero()` / `noxtls_bn_is_one()` and `noxtls_ecdh_compute_shared_secret_ex()`, a secret-dependent `k >= n` branch in `ecc_scalar_recode_fixed()`, zero-`Z` branches in P-384/P-521 `ecc_jpoint_to_affine()`, and variable-time binary GCD on blinded ECDSA nonces (`k^-1 mod n`) plus variable-time `noxtls_bn_mod()` on non-P-256 `r = kG.x mod n`.
- **Fix:**
  - Converted `noxtls_bn_is_zero()` and `noxtls_bn_is_one()` to branchless full-buffer scans.
  - Replaced the `k >= n` branch in `ecc_scalar_recode_fixed()` with zero-heap public-shift constant-time conditional subtractions (`size <= nlen`), and switched P-384/P-521 `ecc_jpoint_to_affine()` to branchless Fermat inversion (`Z^(p-2) mod p`).
  - Replaced the early-exit `break` loop in `noxtls_ecdh_compute_shared_secret_ex()` with a full-buffer OR scan before the single public infinity rejection check.
  - Replaced variable-time binary GCD on secret ECDSA nonces with constant-time Fermat inversion (`p256_scalar_inv_mod_ct` in Montgomery domain for P-256 and low-heap `ecdsa_bn_mod_inv_fermat_ct` for other curves) alongside DRBG multiplicative blinding, and switched non-P-256 `r = kG.x mod n` to `noxtls_bn_mod_ct()`.
- **Action:** Upgrade. No API changes required; verified with Valgrind TIMECOP (`14/14` suites) and dudect statistical timing CI gates.

### DTLS 1.3 PSK binder evaluated before cookie validation

- **Severity:** Medium.
- **Affected:** DTLS 1.3 servers configured with external or resumption PSK support when cookie exchange (`HelloRetryRequest`) is active.
- **Impact:** The server validated incoming ClientHello PSK binders before verifying the stateless DTLS 1.3 cookie and sending a `HelloRetryRequest`. An unauthenticated, spoofed-source UDP peer could trigger unnecessary HMAC binder computations and receive premature PSK-related handshake rejections before proving return-routability.
- **Fix:** DTLS 1.3 servers now validate the cookie and send `HelloRetryRequest` before running PSK binder verification, ensuring unauthenticated packets cannot reach PSK binder evaluation prior to cookie confirmation.
- **Action:** Upgrade. No API changes required.

### Falcon floating-point conversion and comparison branch hardening

- **Severity:** Medium.
- **Affected:** Builds with `NOXTLS_CFG_FEATURE_FALCON=ON` compiled with newer optimizing compilers (Arm GNU 14.2 and GCC 15+), particularly on Cortex-M0+ / ARMv6-M targets.
- **Impact:** Aggressive compiler optimizations on floating-point conversion and mask-comparison helpers in Falcon could transform constant-time bitmask logic into conditional branches dependent on secret signing values, introducing timing side-channel risk during Falcon signing.
- **Fix:** Added explicit constant-time compiler value barriers (`falcon_ct_barrier_u64` and `falcon_ct_barrier_u32`) to Falcon's floating-point conversion and comparison mask helpers so generated machine code remains branch-free across GCC 14/15 and Clang toolchains.
- **Action:** Upgrade. No API changes required.

---

## Low

### Single-block AES-ECB duplicate accelerator hook and error-path zeroization

- **Severity:** Low.
- **Affected:** Builds enabling external AES-ECB hardware accelerator port hooks (`noxtls_aes_ecb.c`).
- **Impact:** Single-block AES-ECB operations could invoke the accelerator port hook twice and leave partial output unzeroed when the accelerator returned an error.
- **Fix:** Removed the duplicate port-hook call and added `noxtls_secure_zero()` on the error path.
- **Action:** Upgrade. No API changes required.

### TLS 1.3 resumption emitted `early_data` without ticket opt-in

- **Severity:** Low (protocol compliance & interoperability).
- **Affected:** TLS 1.3 clients performing session resumption from a `NewSessionTicket`.
- **Impact:** Resumption `ClientHello` messages could include the `early_data (42)` extension even when the server's `NewSessionTicket` did not advertise `max_early_data_size > 0`, violating RFC 8446 Section 4.2.10 and causing strict peers (such as OpenSSL 3.x) to reject the resumption handshake.
- **Fix:** TLS 1.3 client resumption now gates emission of the `early_data (42)` extension strictly on `max_early_data_size > 0` in the stored ticket.
- **Action:** Upgrade. No API changes required.

### X.509 certificate CLI signed-overflow on LLP64 platforms

- **Severity:** Low (host CLI utility only; core library unaffected).
- **Affected:** `applications/cert/main.c` (`noxtls-cert` and `noxtls cert` subcommands) when invoked with explicit `-I der` or `-I pem` flags on platforms where `long` is 32 bits (such as 64-bit Windows MSVC/MinGW).
- **Impact:** The file-size bounds check compared `ftell()` against `(long)UINT32_MAX` (which wraps to `-1L` on 32-bit `long`), causing explicit-format file loads to fail unconditionally; PEM buffers allocated in `read_file_alloc()` also lacked a trailing NUL byte.
- **Fix:** Replaced the check with unsigned comparison `(unsigned long)file_size > (unsigned long)UINT32_MAX` and explicitly NUL-terminated the allocated file buffer.
- **Action:** Upgrade CLI binaries. No library API changes.

---

## Cryptographic, Hardware & Safety Hardening in 0.5.50

In addition to the specific fixes above, NoxTLS 0.5.50 includes the following defense-in-depth hardening:

- **CC310/CC312 hardware RSA-2048 CRT fault-injection & blinding protection:** Clean-room Nordic CC310/CC312 PKA RSA-2048 CRT signing applies blinding and performs Bellcore fault-injection verification (`s^e mod n == m`) before releasing any signature.
- **nRF54L15 CRACEN bounce-buffer zeroization:** Hardware accelerator DMA bounce buffers are wiped across exact used byte spans immediately after cryptographic operations, clearing transient plaintext and key material without stalling small operations.
- **Hardware accelerator validation & fail-closed configuration checks:**
  - Fixed STM32F4 CRYP key-preparation (`ALGOMODE=7`) prior to AES-ECB/CBC decryption and replaced the write-only `CRYP_K0LR` register probe that could silently disable CRYP.
  - Fixed STM32U5 non-AES SKU detection (`STM32U575xx` HASH-only parts) and enforced compile-time hardware-backend mutual-exclusion and boolean validation checks in `noxtls_check_config.h` for ESP32-S31, EFR32xG2x, and STM32WB.
  - Fixed SHA-3/Keccak lane layout consistency when `NOXTLS_PORT_SHA3_ACCEL` is enabled.
- **MISRA C:2025 & static-analysis hardening:**
  - Reduced conclusive Required MISRA C:2025 findings from **224 (0.5.0) to 17 (0.5.50)** across all 155 translation units (**0 Mandatory**, and **0 conclusive Required** in embedded `-DNOXTLS_CONFIG_STATIC_MEMORY=1 -DNOXTLS_HAVE_FILE_IO=0` builds).
  - Eliminated recursion in Falcon FFT/NTT signing and key-generation paths (Rule 17.2), consolidated heap management into `noxtls_memory.c`, and achieved **0 errors** across exhaustive Cppcheck and Clang-Tidy runs.
- **Automated security verification & supply-chain integrity:**
  - Added continuous CI security gates covering Clang **ASan + UBSan + LSan** across all 589 CTest unit tests, **8 libFuzzer targets** (`tests/fuzz/` with 45 seed corpora), **Valgrind TIMECOP / ctgrind** taint verification, and **dudect** statistical timing checks (`tests/ct/`).
  - Added **CycloneDX 1.5 SBOM** (`noxtls-v0.5.50.cdx.json`) and **`SHA256SUMS.txt`** checksum generation to release workflows, with verification instructions documented in `SECURITY.md`.
- **Post-quantum migration guidance:** Added NSA CNSA 2.0 quantum-vulnerability guidance across classical public-key, PAKE, AES-128, and SHA-256 documentation pages.

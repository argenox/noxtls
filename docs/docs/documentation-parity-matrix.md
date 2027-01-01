---
sidebar_position: 9
title: Documentation Parity Matrix
description: "NoxTLS documentation: Documentation Parity Matrix."
---

# Documentation Parity Matrix

This matrix tracks documentation coverage for the `noxtls` surface area and parity targets relative to a full cryptography/TLS docs hub model.

## Coverage Baseline

- Scope: current docs tree (`docs/docs`) only.
- Source of truth for API surface: headers and implementation in `noxtls-lib`.
- Parity model: complete API families + user guides + project/security/process pages, adapted to `noxtls`.

## Module Coverage Matrix

| Area | Implemented in code | Current docs | Gap status |
| --- | --- | --- | --- |
| TLS 1.0/1.1/1.2/1.3 and DTLS | `noxtls-lib/tls/*` | `api/tls*.md`, `api/dtls*.md`, `tls.md`, `dtls13.md` | Covered (including TLS 1.2 RPK RFC 7250, DTLS 1.2/1.3, and PQC in `tls13_pqc`) |
| X.509 / certificate parse + verify | `noxtls-lib/certs/noxtls_x509.*` | `api/certs.md`, `cnsa2-integration.md` | Covered (classical, EdDSA, ML-DSA, SLH-DSA, explicit policy, raw extensions) |
| Symmetric encryption | `noxtls-lib/encryption/*` | `api/encryption.md` + algorithm pages | Covered |
| Hash / digest / SHA-3 | `noxtls-lib/mdigest/*` | `api/mdigest.md` + algorithm pages | Covered |
| DRBG | `noxtls-lib/drbg/*` | `api/drbg.md` | Covered |
| Classical PKC (RSA/ECC/DSA/DH/X25519/X448/EdDSA) | `noxtls-lib/pkc/*` | `api/pkc.md` + algorithm pages | Covered |
| ML-KEM (FIPS 203) | `noxtls-lib/pkc/mlkem/*` | `api/mlkem.md`, `quantum-crypto.md` | Covered |
| ML-DSA (FIPS 204) | `noxtls-lib/pkc/mldsa/*` | `api/mldsa.md`, `quantum-crypto.md` | Covered |
| TLS 1.3 PQ groups/signatures & CNSA 2.0 | `noxtls-lib/tls/noxtls_tls_common.h`, `noxtls_tls13.*` | `api/tls13_pqc.md`, `cnsa2-*.md` | Covered |
| Build/profile/feature & perf knobs | `CMakeLists.txt`, `noxtls_config.h`, `noxtls_check_config.h` | `configuration-guide.md`, `api/build_config.md`, `BUILDING.md` | Covered (0.5.50 perf/ASM/HW knobs & CNSA 2.0 profile) |
| Applications | `applications/*` | `docs/applications/*` | Covered |
| Key derivation (HKDF, PBKDF2) | `noxtls-lib/kdf/*` | `api/kdf.md` | Covered |
| AES key wrap (RFC 3394) | `noxtls-lib/encryption/aes/noxtls_aes_keywrap.*` | `api/aes_keywrap.md` | Covered |
| SPAKE2+ / Matter PASE | `noxtls-lib/pake/*` | `spake2p.md`, `api/spake2p.md` | Covered |
| EC-JPAKE / DTLS 1.2 EC-JPAKE suite | `noxtls-lib/pake/noxtls_ecjpake*`, `noxtls-lib/tls/noxtls_tls12_ecjpake*` | `ecjpake.md` | Covered |
| Threading & HW accelerator ports | `noxtls-lib/common/noxtls_threading.h`, `noxtls-lib/vendor/*`, `ports/*` | `porting-guide.md`, `demos/esp32.md`, `*-accelerator.md` | Covered (0.5.50 ESP32-S31, CC310/CC312, ESP-IDF v5/v6) |
| MISRA C:2025 & static analysis | `misra/README.md`, `misra/analysis-notes.md`, `scripts/misra/*` | `misra-c.md` | Covered (0.5.50 CodeNox 0.2.1, Cppcheck exhaustive, Clang-Tidy) |
| Benchmarks & memory footprint | Internal benchmark suite | `benchmarks/*`, `memory-usage.md` | Covered (0.5.50 nRF52840, nRF54L15, ESP32-S31 + NoxOS, STM32F439ZI, STM32U575ZI-Q, Host x86_64) |

## High-Priority Gaps

1. Add first-class PQC API docs for ML-KEM and ML-DSA.
2. Add TLS 1.3 PQ integration page (named groups, hybrid groups, signature schemes, setup APIs).
3. Update PKC/TLS13/certs/build configuration docs to include PQC feature gates and dependencies.
4. Add full-hub support pages for project/process/security-reporting navigation.
5. Reconcile release metadata and versioning guidance with current releases and recent changes.

## Parity Completion Criteria

Documentation parity for this pass is considered complete when:

- Every implemented crypto family has at least one discoverable top-level API page.
- PQC is documented in PKC, TLS, certs, and build/config guides with working cross-links.
- Site navigation includes user docs, API docs, project/process pages, and security reporting paths.
- Release notes and changelog reflect recent platform/security/PQC work in consistent format.
- Docs build passes and internal links resolve without warnings promoted to errors.

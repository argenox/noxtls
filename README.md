<div align="center">
  <img src="docs/static/img/noxtls-logo-50.webp" alt="NoxTLS" width="200" />
</div>

# NoxTLS™

**A TLS, DTLS and cryptography library in C99 for embedded and constrained systems, by Argenox.**

[![Build](https://github.com/argenox/noxtls/actions/workflows/build-applications.yml/badge.svg)](https://github.com/argenox/noxtls/actions/workflows/build-applications.yml)
[![Static Analysis](https://github.com/argenox/noxtls/actions/workflows/static-analysis.yml/badge.svg)](https://github.com/argenox/noxtls/actions/workflows/static-analysis.yml)
[![CodeQL](https://github.com/argenox/noxtls/actions/workflows/codeql.yml/badge.svg)](https://github.com/argenox/noxtls/actions/workflows/codeql.yml)

**Documentation:** https://docs.noxtls.com  
**Website:** https://argenox.com  
**Issues:** https://github.com/argenox/noxtls/issues

## Why NoxTLS

- **Small footprint.** Every protocol version and algorithm is a build option. Profiles such as `minimal_tls_client` and `crypto_only` select a feature set in one step.
- **No hidden I/O.** You provide send and receive callbacks, so the same code runs on BSD sockets, lwIP, Zephyr sockets or a modem driver.
- **Predictable memory.** Use the system heap, a static buffer pool, or build-time sized static memory with no heap at all.
- **Conservative defaults.** TLS 1.0 and 1.1 are off. TLS 1.2 CBC and static RSA suites are opt-in. Clients have no default trust store.
- **Side-channel profiles.** Choose `performance`, `balanced` (default) or `constant_time_strict` at build time.
- **MISRA C:2025 & security verification.** The code is written against MISRA C:2025 (0 conclusive Mandatory, 17 conclusive Required in default builds; 0 in static-memory, stdio-free builds). Static analysis (cppcheck, clang-tidy, scan-build), CodeQL, ASan + UBSan, libFuzzer, Valgrind TIMECOP, and dudect run in CI.
- **Portable.** Cortex-M, embedded Linux, desktop, [Zephyr RTOS](ports/zephyr/README.md) and [ESP-IDF](ports/esp-idf/README.md).

## Features

- TLS 1.3 and TLS 1.2 client and server: session resumption, external PSK, mutual TLS, ALPN, SNI, record size limit
- DTLS 1.3 (RFC 9147) and DTLS 1.2: cookies, retransmission, replay protection, Connection ID
- X.509 parsing and chain verification, CRLs, host name checks, certificate generation
- AES (ECB, CBC, CTR, CFB, OFB, XTS, GCM, CCM, CMAC, key wrap), ChaCha20-Poly1305, ARIA, Camellia
- SHA-2, SHA-3 and SHAKE, BLAKE2, HMAC, HKDF, PBKDF2 (opt-in)
- RSA, ECDSA and ECDH on P-256, P-384 and P-521, X25519, X448, Ed25519, Ed448 (opt-in), DH
- Deterministic random bit generator (DRBG) with a pluggable entropy source
- Post-quantum algorithms, all opt-in: ML-KEM, HQC, ML-DSA, SLH-DSA, Falcon, LMS/HSS and XMSS, with pure and hybrid ML-KEM key exchange in TLS 1.3
- CNSA 2.0 profile for TLS 1.3 (`cnsa2_tls13`)
- SPAKE2+ (RFC 9383) with a Matter PASE profile, and EC-JPAKE (RFC 8236) with the DTLS 1.2 `TLS_ECJPAKE_WITH_AES_128_CCM_8` suite for Thread commissioning (opt-in)
- Hardware acceleration backends for ESP32, STM32, nRF, EFR32, CC13xx and the ATECC608 secure element
- Legacy algorithms for interoperability: SHA-1, MD5, MD4, RIPEMD-160, DES, RC4, DSA

## Project Status

- In Beta. The current release is 0.5.50. APIs can still change between minor releases.
- Actively developed, with continuous integration on Linux, macOS and Windows.
- Release 0.5.50 adds software and clean-room hardware cryptographic optimizations across Cortex-M4/M33/M7, Cortex-A9/A53+, RISC-V, and x86_64, constant-time ECC/ECDH/ECDSA/bignum hardening verified under Valgrind TIMECOP and dudect, continuous ASan + UBSan + libFuzzer CI gates, and CycloneDX 1.5 SBOM + SHA256SUMS release artifacts. See the [release notes](https://docs.noxtls.com/docs/release-notes), [security fixes](https://docs.noxtls.com/docs/security-fixes), and [benchmarks](https://docs.noxtls.com/docs/benchmarks).
- To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Getting Started

### Build from source

```bash
git clone https://github.com/argenox/noxtls.git
cd noxtls
cmake -S . -B build -D BUILD_TESTS=OFF
cmake --build build --config Release
```

The command line tools are written to `binary/`. Run a first test:

```bash
./binary/dtls_psk_demo 1.3
```

See [BUILDING.md](BUILDING.md) for platform notes and install options, and the [Quickstart](https://docs.noxtls.com/docs/start-here/quickstart) for the next steps.

### Homebrew

```bash
brew tap argenox/noxtls
brew install noxtls
```

This installs the static libraries, headers, CMake and pkg-config metadata, and the command line tools.

### Use it in your project

```cmake
add_subdirectory(path/to/noxtls noxtls)
target_link_libraries(your_app PRIVATE noxtls_tls)
```

Complete example programs are in [`applications/examples/`](applications/examples): a TLS client, a TLS server and a DTLS 1.3 PSK endpoint. The documentation explains each one step by step.

## Documentation

The [NoxTLS documentation](https://docs.noxtls.com) is built with Docusaurus from the `docs/` directory. Use the version menu in the navigation bar to switch between releases, for example 0.5.50, 0.4.0 and 0.3.4. [docs/VERSIONING.md](docs/VERSIONING.md) describes how a release snapshot is made.

## License

NoxTLS is dual-licensed under GPL-2.0-or-later and a commercial license from Argenox Technologies LLC. See [LICENSE.md](LICENSE.md).

NoxTLS and Argenox are trademarks of Argenox Technologies LLC. All other trademarks belong to their respective owners.

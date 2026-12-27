---
title: HQC Key Encapsulation
---

# HQC Key Encapsulation

NoxTLS implements the HQC team's [v5.1.0 specification](https://pqc-hqc.org/resources.html) for all three parameter sets. NIST has selected HQC for standardization and the FIPS standard is pending. The [TLS draft](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/03/) leaves the group codepoints unassigned, so NoxTLS uses private-use IDs. The CNSA 2.0 profile uses ML-KEM-1024 and cannot be combined with the private-use HQC settings.

## Build and call the KEM

Enable `-DNOXTLS_CFG_FEATURE_HQC=ON` in CMake. The default is off. Non-CMake builds select `NOXTLS_FEATURE_HQC=1` and compile the four `noxtls_hqc*.c` sources under `noxtls-lib/pkc/hqc`. HQC requires PKC, SHA-3, and AES-256 for the CTR-DRBG. The reference backend uses little-endian targets and allocates scratch storage through the NoxTLS allocator. HQC-256 decapsulation uses about 204 KiB of scratch storage, plus the caller's buffers and allocator overhead.

Include `pkc/hqc/noxtls_hqc.h` and use `noxtls_hqc_keygen()`, `noxtls_hqc_encaps()`, and `noxtls_hqc_decaps()`. The length helpers return the exact public-key and ciphertext sizes. Every set uses a 32-byte compressed secret key and returns a 32-byte shared secret.

| Parameter set | Public key (bytes) | Ciphertext (bytes) |
| --- | ---: | ---: |
| `NOXTLS_HQC_128` | 2,241 | 4,433 |
| `NOXTLS_HQC_192` | 4,514 | 8,978 |
| `NOXTLS_HQC_256` | 7,237 | 14,421 |

Decapsulation checks the input length and uses implicit rejection for invalid ciphertexts of the expected length. Authenticate the protocol exchange that uses the resulting key. The deterministic APIs accept explicit randomness for key provisioning and test vectors.

## Test a private-use TLS or DTLS connection

Configure the same group on both endpoints before handshaking. Use `noxtls_tls13_set_hqc_group()` on a TLS or DTLS 1.3 context or `noxtls_tls_connection_set_hqc_group()` through the unified TLS API. Check the setter's return value. A connection configured this way must negotiate the selected group. The TLS draft leaves its code points unassigned, so these IDs are for peers that agree to this private mapping.

| Group | Private-use ID |
| --- | --- |
| `HQCKEM128` | `0xFE50` |
| `HQCKEM192` | `0xFE51` |
| `HQCKEM256` | `0xFE52` |
| `HQCKEM192X25519` | `0xFE53` |
| `HQCKEM256X448` | `0xFE54` |
| `HQCKEM192MLKEM768` | `0xFE55` |
| `HQCKEM256MLKEM1024` | `0xFE56` |
| `HQCKEM192MLKEM768X25519` | `0xFE57` |
| `HQCKEM256MLKEM1024X448` | `0xFE58` |

Hybrid groups require each constituent algorithm in the build. Enable `-DNOXTLS_CFG_FEATURE_ML_KEM=ON` for the ML-KEM hybrids. DTLS uses its normal handshake fragmentation and cookie retry. Run `pq_hqc_kat`, `tls13_hqc_key_exchange`, and `dtls13_hqc_key_exchange` to check the implementation on the target toolchain.

The tests use the team's v5.1.0 vectors and NoxTLS endpoints for draft handshakes. Independent peer testing, target-specific side-channel review, and reconciliation with final algorithm and wire specifications are needed before a production deployment.

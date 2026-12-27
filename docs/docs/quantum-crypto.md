---
sidebar_position: 5
title: Post-Quantum Cryptography (PQC)
description: "Overview of the post-quantum algorithms in NoxTLS: ML-KEM, HQC, ML-DSA, SLH-DSA, Falcon, LMS/HSS and XMSS, their status, build flags and TLS 1.3 integration."
---

# Post-Quantum Cryptography

Large quantum computers are expected to break the public-key schemes in wide use today, RSA and elliptic-curve cryptography. An attacker can also record encrypted traffic now and decrypt it later, so data that must stay confidential for many years is at risk before such a computer exists.

NoxTLS includes post-quantum key establishment and signature algorithms so that you can migrate in stages. All of them are off by default.

## Algorithms

| Algorithm | Type | Specification | CMake option | API |
| --- | --- | --- | --- | --- |
| ML-KEM-512, 768, 1024 | Key encapsulation | NIST FIPS 203 | `NOXTLS_CFG_FEATURE_ML_KEM` | [ML-KEM](./api/mlkem.md) |
| HQC-128, 192, 256 | Key encapsulation | HQC team specification v5.1.0 | `NOXTLS_CFG_FEATURE_HQC` | [HQC](./api/hqc.md) |
| ML-DSA-44, 65, 87 | Signature | NIST FIPS 204 | `NOXTLS_CFG_FEATURE_ML_DSA` | [ML-DSA](./api/mldsa.md) |
| SLH-DSA, 12 parameter sets | Signature, stateless hash-based | NIST FIPS 205 | `NOXTLS_CFG_FEATURE_SLH_DSA` | [SLH-DSA](./api/slhdsa.md) |
| Falcon-512, 1024 | Signature | Falcon round 3 specification | `NOXTLS_CFG_FEATURE_FALCON` | [Falcon](./api/falcon.md) |
| LMS and HSS | Signature, stateful hash-based | RFC 8554, NIST SP 800-208 | `NOXTLS_CFG_FEATURE_LMS_HSS` | [LMS and HSS](./api/lms.md) |
| XMSS and XMSS^MT | Signature, stateful hash-based | RFC 8391, NIST SP 800-208 | `NOXTLS_CFG_FEATURE_XMSS` | [XMSS](./api/xmss.md) |

Notes on status:

- HQC implements the HQC team's v5.1.0 specification. NIST selected HQC for standardization and the FIPS standard is pending.
- Falcon follows the round 3 specification. NIST selected it for standardization as FN-DSA and that FIPS standard is also pending.
- Known-answer tests for these algorithms are in `ut/pq`. They are functional tests, not a FIPS validation.

## Which algorithm to use

| Need | Use |
| --- | --- |
| Key exchange in TLS 1.3 with existing peers | A hybrid group such as X25519 with ML-KEM-768 |
| Key exchange and signatures under CNSA 2.0 | ML-KEM-1024 and ML-DSA-87 |
| A second key encapsulation mechanism that does not rely on lattices | HQC |
| General-purpose signatures | ML-DSA |
| Signatures that rely only on hash functions, with no signing state | SLH-DSA |
| Firmware signatures with small verifiers, where you can manage signing state | LMS or XMSS |
| The smallest signatures, on a signer with a double-precision FPU | Falcon |

## TLS 1.3 and DTLS 1.3

| Feature | Code points | Details |
| --- | --- | --- |
| ML-KEM key shares, standalone and hybrid with X25519 | IANA values for the standalone groups and for X25519 with ML-KEM-768, private-use values for the other hybrids | [TLS 1.3 PQC](./api/tls13_pqc.md) |
| HQC key shares, standalone and hybrid | Private-use `0xFE50` to `0xFE58`, following draft-preussmattsson-tls-hqckem | [HQC](./api/hqc.md) |
| ML-DSA CertificateVerify | IANA `0x0904` to `0x0906` | [TLS 1.3 PQC](./api/tls13_pqc.md) |
| SLH-DSA and Falcon CertificateVerify | Private-use | [SLH-DSA](./api/slhdsa.md), [Falcon](./api/falcon.md) |

A private-use code point works only between peers that agree on the same mapping. Expect those values to change when the standards are final.

X.509 certificate and CRL verification supports ML-DSA signatures, and SLH-DSA and Falcon signatures when those features are enabled. See [Certificates](./api/certs.md).

## CNSA 2.0

NoxTLS provides an opt-in strict profile for the CNSA 2.0 TLS 1.3 draft and a per-connection policy for staged migration. The profile uses ML-KEM-1024 and ML-DSA-87 in TLS, certificates and revocation status. It cannot be combined with HQC. Start with the [CNSA 2.0 integration guide](./cnsa2-integration.md).

## Build

Enable the algorithms you need:

```bash
cmake -S . -B build \
  -DNOXTLS_CFG_FEATURE_ML_KEM=ON \
  -DNOXTLS_CFG_FEATURE_ML_DSA=ON
cmake --build build
```

Add `-DNOXTLS_CFG_FEATURE_HQC=ON`, `-DNOXTLS_CFG_FEATURE_SLH_DSA=ON`, `-DNOXTLS_CFG_FEATURE_FALCON=ON`, `-DNOXTLS_CFG_FEATURE_LMS_HSS=ON` or `-DNOXTLS_CFG_FEATURE_XMSS=ON` for the others. HQC also needs SHA-3 and AES-256.

For the CNSA 2.0 build, select the profile instead:

```bash
cmake -S . -B build-cnsa2 -DNOXTLS_PROFILE=cnsa2_tls13
```

See the [Configuration guide](./configuration-guide.md) and [Build configuration checks](./api/build_config.md).

## Migration approach

1. Start with a hybrid TLS key exchange where you need to interoperate with existing peers.
2. Enable post-quantum signatures first where you control both endpoints, and measure handshake size, time and memory on your target.
3. Keep the algorithm choice in configuration and in your certificate pipeline, not in code, so that you can change it.
4. Follow the standards. Be ready to update private-use code points when final values are assigned.

## Memory

Post-quantum keys, ciphertexts and signatures are larger than their classical counterparts, and some operations need large working buffers.

| Algorithm | Largest item |
| --- | --- |
| ML-KEM-1024 | 1,568-byte public key and ciphertext |
| HQC-256 | 14,421-byte ciphertext and about 204 KiB of heap during decapsulation |
| ML-DSA-87 | 4,627-byte signature and an 11,264-byte workspace |
| SLH-DSA | Signatures up to 49,856 bytes |
| Falcon-1024 | 88,072-byte workspace for key generation and 82,512 bytes for signing |

Each API page has the full size tables. For TLS buffer sizing see [Memory usage](./memory-usage.md).

## Security notes

- A post-quantum rollout is an interoperability program. Test against the peer implementations you deploy with.
- Keep applying the classical rules: validate certificates, protect private keys and keep the default policy unless you have a reason to change it.
- Falcon signing uses IEEE-754 binary64 arithmetic on the secret key. On a core with no double-precision FPU (for example Cortex-M0, M3, M4 and M33, or RV32 without the D extension) the compiler runtime emulates it, and its instruction count depends on operand values, so signing time can leak key information to a local timing or power observer. Falcon verification uses integers only and is not affected. Define `NOXTLS_FALCON_REQUIRE_HW_DOUBLE=1` to make such a build fail at compile time, and sign with ML-DSA or SLH-DSA on those cores.
- Falcon signing rejects a secret key that decodes but does not satisfy the NTRU equation `f*G - g*F = q` with `NOXTLS_RETURN_BAD_DATA`, instead of looping in the sampler.
- ML-KEM: use `noxtls_mlkem_encaps_ex()` and `noxtls_mlkem_decaps_ex()` for keys and ciphertexts received from a peer. They take the received length and reject a value of the wrong size instead of reading past it.
- LMS/HSS and XMSS: a sign or reserve call made while another sign on the same key is still in progress (for example from inside the persistence callback) returns `NOXTLS_RETURN_FAILED` and does not touch the key. This guard is a flag, not a lock. Serialize signing across threads.
- LMS and XMSS private keys are stateful. Never restore an older copy of a private key. See the persistence rules on the [LMS](./api/lms.md) and [XMSS](./api/xmss.md) pages.

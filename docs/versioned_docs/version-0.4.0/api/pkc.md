---
sidebar_position: 25
title: Public key crypto
description: "Index of the NoxTLS public key cryptography API: classical and post-quantum algorithms, their build options and defaults, and the shared PKC random number generator."
---

# Public key crypto

Public key cryptography in NoxTLS is split into one page per algorithm. All of it builds into the `noxtls_pkc` library target and is enabled by `NOXTLS_CFG_FEATURE_PKC` (default `ON`) plus one option per algorithm.

## Classical algorithms

| Page | What it covers | CMake option | Default |
|---|---|---|---|
| [ECC, ECDH and ECDSA](./ecc.md) | NIST, Brainpool and Koblitz curves, points, keys, ECDH key agreement, ECDSA signatures | `NOXTLS_CFG_FEATURE_ECC`, `NOXTLS_CFG_FEATURE_ECDH`, `NOXTLS_CFG_FEATURE_ECDSA` | `ON` |
| [ECC opaque keys](./ecc_opaque.md) | ECDSA and ECDH with the private key held in a secure element | `NOXTLS_CFG_FEATURE_ATECC608` | `OFF` |
| [RSA](./rsa.md) | Key generation, PKCS#1 v1.5 encryption and signatures, RSASSA-PSS | `NOXTLS_CFG_FEATURE_RSA` | `ON` |
| [DSA](./dsa.md) | FIPS 186-4 DSA for legacy interoperability | `NOXTLS_CFG_FEATURE_DSA` | `ON` |
| [Diffie-Hellman (FFDHE)](./dh.md) | RFC 7919 finite-field groups, key generation, shared secret | `NOXTLS_CFG_FEATURE_DH` | `ON` |
| [X25519](./x25519.md) | Curve25519 key agreement | `NOXTLS_CFG_FEATURE_X25519` | `ON` |
| [X448](./x448.md) | Curve448 key agreement | `NOXTLS_CFG_FEATURE_X448` | `ON` |
| [Ed25519](./ed25519.md) | EdDSA signatures over Curve25519 | `NOXTLS_CFG_FEATURE_ED25519` | `ON` |
| [Ed448](./ed448.md) | EdDSA signatures over Curve448 | `NOXTLS_CFG_FEATURE_ED448` | `OFF` |

RSA, DSA and DH also need `NOXTLS_CFG_FEATURE_BIGNUM` (default `ON`).

## Post-quantum and hash-based algorithms

| Page | What it covers | CMake option | Default |
|---|---|---|---|
| [ML-KEM](./mlkem.md) | Key encapsulation (FIPS 203) | `NOXTLS_CFG_FEATURE_ML_KEM` | `OFF` |
| [HQC](./hqc.md) | Code-based key encapsulation | `NOXTLS_CFG_FEATURE_HQC` | `OFF` |
| [ML-DSA](./mldsa.md) | Signatures (FIPS 204) | `NOXTLS_CFG_FEATURE_ML_DSA` | `OFF` |
| [SLH-DSA](./slhdsa.md) | Stateless hash-based signatures (FIPS 205) | `NOXTLS_CFG_FEATURE_SLH_DSA` | `OFF` |
| [Falcon](./falcon.md) | Lattice signatures | `NOXTLS_CFG_FEATURE_FALCON` | `OFF` |
| [LMS and HSS](./lms.md) | Stateful hash-based signatures (RFC 8554, SP 800-208) | `NOXTLS_CFG_FEATURE_LMS_HSS` | `OFF` |
| [XMSS](./xmss.md) | Stateful hash-based signatures (RFC 8391, SP 800-208) | `NOXTLS_CFG_FEATURE_XMSS` | `OFF` |
| [TLS 1.3 PQC](./tls13_pqc.md) | Post-quantum and hybrid key exchange and signatures in TLS 1.3 | | |

## Higher-level modules built on PKC

| Page | What it covers |
|---|---|
| [Firmware verification](./firmware.md) | Signed firmware manifest, streaming image hash and anti-rollback boot authorization |
| [SPAKE2+ and Matter PASE](./spake2p.md) | Password-authenticated key exchange |
| [EC J-PAKE](./ecjpake.md) | Password-authenticated key exchange, used for Thread commissioning over DTLS |
| [Certificates](./certs.md) | X.509 parsing, chain verification and key loading from PEM and DER |

Dependency checks between these options are enforced at configure time by CMake and at compile time by [Build configuration checks](./build_config.md).

## Choosing an algorithm

| Task | Use | Notes |
|---|---|---|
| Key agreement | X25519 | Fastest, 32-byte keys. Use ECDH P-256 or P-384 where NIST curves are required. |
| Signatures on a constrained device | Ed25519 or ECDSA P-256 | Ed25519 needs no random numbers when signing |
| Interoperate with an RSA PKI | RSA with PSS | At least 2048-bit keys |
| Firmware signing with a long service life | ML-DSA-87, LMS or XMSS | See [Firmware verification](./firmware.md) |
| Private key in a secure element | ECC opaque keys | P-256 through a crypto provider |

## Random numbers for PKC

```c
#include "pkc/noxtls_pkc_rng.h"
```

Key generation, ECDSA nonces, RSA blinding and PSS salts draw from one CTR-DRBG that the PKC modules share. It seeds itself on first use from the library entropy source, so a port must provide entropy before the first PKC call that needs randomness. See [RNG and entropy](../guides/entropy.md) and [DRBG](./drbg.md).

| Macro | Default | Effect |
|---|---|---|
| `NOXTLS_PKC_SHARED_DRBG` | 1 | 1: one DRBG state for all PKC modules. 0: one state per module. |
| `NOXTLS_PKC_RNG_RESEED_INTERVAL` | 1024 | Requests between reseeds from the entropy source. 0 keeps only the SP 800-90A limit. |

The DRBG is shared mutable state. Install lock callbacks with `noxtls_drbg_set_lock_callbacks()` or serialize all PKC random generation, which includes concurrent TLS handshakes, yourself. See [Threading](../guides/threading.md).

### `noxtls_pkc_rng_generate`

```c
noxtls_return_t noxtls_pkc_rng_generate(noxtls_pkc_rng_slot_t slot,
                                        uint8_t *out,
                                        uint32_t requested_bits);
```

Fill a buffer with random bits from the PKC CTR-DRBG.

The DRBG (SP 800-90A CTR_DRBG with derivation function; AES-256 when `NOXTLS_FEATURE_AES_256`, else AES-128) is instantiated on first use with 3/2 x security strength bits from `noxtls_drbg_get_entropy()` and a personalization string naming the PKC DRBG (and slot), reseeded from the entropy source every `NOXTLS_PKC_RNG_RESEED_INTERVAL` requests, and (hosted POSIX, `NOXTLS_DRBG_FORK_DETECT`) reseeded in a forked child before its first output. When a call fails, out is wiped; if the DRBG state was invalidated (AES failure) the next call re-instantiates from fresh entropy, if only the entropy source failed the next call retries the reseed.

Concurrency: the first-use check, instantiation, reseed and generate run as one critical section under the integrator lock installed with `noxtls_drbg_set_lock_callbacks()`, and a new state is seeded locally and published only once complete. With no lock installed (the default) the library does not lock: with `NOXTLS_PKC_SHARED_DRBG`=1 callers must then serialize ALL PKC random generation (keygen, signing nonces, blinding, and therefore concurrent TLS handshakes) across threads; with 0 only calls from the same module must be serialized.

**Parameters:**

- `slot` (in): Requesting module (`NOXTLS_PKC_RNG_SLOT_ECC` and so on).
- `out` (out): Receives the random bits. Caller-allocated, at least (requested_bits + 7) / 8 bytes.
- `requested_bits` (in): Number of bits, 1 to `DRBG_MAX_BITS_PER_REQUEST`.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if out is NULL. Otherwise the DRBG or entropy error.

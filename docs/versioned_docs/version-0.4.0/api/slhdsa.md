---
title: SLH-DSA
description: "NoxTLS SLH-DSA (FIPS 205) API for stateless hash-based post-quantum signatures: parameter sets, sizes, context strings, return codes and a complete example."
keywords:
  - noxtls
  - slh-dsa
  - fips 205
  - post-quantum signatures
---

# SLH-DSA

SLH-DSA is the stateless hash-based signature scheme standardized in NIST FIPS 205. NoxTLS implements all twelve SHA-2 and SHAKE parameter sets.

Header: `pkc/slhdsa/noxtls_slhdsa.h`.

## Purpose

Use SLH-DSA when you want a post-quantum signature whose security depends only on hash functions and that keeps no signing state. The cost is size and time: signatures are 7,856 to 49,856 bytes and signing is slow compared with [ML-DSA](./mldsa.md). It suits firmware and root-of-trust signatures that are made rarely and verified often.

If you can manage signing state, [LMS and HSS](./lms.md) and [XMSS](./xmss.md) give smaller hash-based signatures.

## Enablement

| Item | Value |
| --- | --- |
| CMake option | `-DNOXTLS_CFG_FEATURE_SLH_DSA=ON` (default `OFF`) |
| Config macro | `NOXTLS_FEATURE_SLH_DSA` |
| Requires | `NOXTLS_CFG_FEATURE_PKC` (checked by `noxtls_check_config.h`) |
| Excluded by | the `cnsa2_tls13` profile, which turns SLH-DSA off |

```bash
cmake -S . -B build -DNOXTLS_CFG_FEATURE_SLH_DSA=ON
cmake --build build
```

Key generation, signing and verification are implemented for every parameter set below. Known-answer tests against NIST ACVP vectors are in `ut/pq/slhdsa_kat_test.c`. TLS 1.3 and X.509 dispatch is available behind the same feature flag.

## Parameter sets and sizes

All sizes are in bytes. The `S` sets have small signatures and slow signing. The `F` sets sign faster and have larger signatures. Seed length is the length of each of the three seeds that `noxtls_slhdsa_keygen_from_seed` takes.

| Parameter | NIST category | Public key | Secret key | Signature | Seed length |
| --- | ---: | ---: | ---: | ---: | ---: |
| `NOXTLS_SLHDSA_SHA2_128S` | 1 | 32 | 64 | 7,856 | 16 |
| `NOXTLS_SLHDSA_SHA2_128F` | 1 | 32 | 64 | 17,088 | 16 |
| `NOXTLS_SLHDSA_SHA2_192S` | 3 | 48 | 96 | 16,224 | 24 |
| `NOXTLS_SLHDSA_SHA2_192F` | 3 | 48 | 96 | 35,664 | 24 |
| `NOXTLS_SLHDSA_SHA2_256S` | 5 | 64 | 128 | 29,792 | 32 |
| `NOXTLS_SLHDSA_SHA2_256F` | 5 | 64 | 128 | 49,856 | 32 |
| `NOXTLS_SLHDSA_SHAKE_128S` | 1 | 32 | 64 | 7,856 | 16 |
| `NOXTLS_SLHDSA_SHAKE_128F` | 1 | 32 | 64 | 17,088 | 16 |
| `NOXTLS_SLHDSA_SHAKE_192S` | 3 | 48 | 96 | 16,224 | 24 |
| `NOXTLS_SLHDSA_SHAKE_192F` | 3 | 48 | 96 | 35,664 | 24 |
| `NOXTLS_SLHDSA_SHAKE_256S` | 5 | 64 | 128 | 29,792 | 32 |
| `NOXTLS_SLHDSA_SHAKE_256F` | 5 | 64 | 128 | 49,856 | 32 |

| Macro | Value |
| --- | ---: |
| `NOXTLS_SLHDSA_MAX_PUBLIC_KEY_LEN` | 64 |
| `NOXTLS_SLHDSA_MAX_SECRET_KEY_LEN` | 128 |
| `NOXTLS_SLHDSA_MAX_SIGNATURE_LEN` | 49856 |
| `NOXTLS_SLHDSA_MAX_CONTEXT_LEN` | 255 |

`NOXTLS_SLHDSA_NONE` (value 0) is not a parameter set. Every function rejects it.

## Working memory

The SLH-DSA functions make no heap allocation of their own. The signature buffer is the large item: place it in static storage or on the heap, not on a small task stack. The 0.3.15 release notes record at most about 4 KB of stack on Cortex-M4 for the post-quantum algorithms. Measure on your own target if the stack is tight.

## Example

This program generates a key pair for SLH-DSA-SHAKE-128f, signs a message and verifies the signature. It compiles against the 0.4.0 headers with `NOXTLS_CFG_FEATURE_SLH_DSA=ON`.

```c
#include <stdint.h>
#include <stdio.h>
#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "pkc/slhdsa/noxtls_slhdsa.h"

int main(void)
{
    const noxtls_slhdsa_param_t param = NOXTLS_SLHDSA_SHAKE_128F;
    static const uint8_t message[] = "release manifest";
    uint8_t pk[NOXTLS_SLHDSA_MAX_PUBLIC_KEY_LEN];
    uint8_t sk[NOXTLS_SLHDSA_MAX_SECRET_KEY_LEN];
    static uint8_t sig[17088]; /* noxtls_slhdsa_signature_len(NOXTLS_SLHDSA_SHAKE_128F) */
    uint32_t sig_len = sizeof(sig);
    noxtls_return_t rc;

    if(noxtls_slhdsa_signature_len(param) > sizeof(sig)) {
        return 1;
    }

    rc = noxtls_slhdsa_keygen(param, pk, sk);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("keygen failed: %d\n", (int)rc);
        return 1;
    }

    /* sig_len is capacity in, length out. */
    rc = noxtls_slhdsa_sign(param, sk, message, (uint32_t)sizeof(message) - 1U, sig, &sig_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("sign failed: %d\n", (int)rc);
        return 1;
    }

    rc = noxtls_slhdsa_verify(param, pk, message, (uint32_t)sizeof(message) - 1U, sig, sig_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("verify failed: %d\n", (int)rc);
        return 1;
    }
    printf("SLH-DSA-SHAKE-128f signature verified (%u bytes)\n", (unsigned)sig_len);

    noxtls_secure_zero(sk, sizeof(sk));
    return 0;
}
```

Link the program with the CMake targets `noxtls_pkc`, `noxtls_drbg`, `noxtls_hash`, `noxtls_encryption` and `noxtls_common`.

## Functions

All buffers are owned by the caller. The library keeps no pointer after a call returns. Key buffers have no length argument: the functions read and write exactly the length for `param`.

### `noxtls_slhdsa_public_key_len`

```c
uint32_t noxtls_slhdsa_public_key_len(noxtls_slhdsa_param_t param);
```

Returns the public key length in bytes, or `0` for an unsupported parameter.

### `noxtls_slhdsa_secret_key_len`

```c
uint32_t noxtls_slhdsa_secret_key_len(noxtls_slhdsa_param_t param);
```

Returns the secret key length in bytes, or `0` for an unsupported parameter.

### `noxtls_slhdsa_signature_len`

```c
uint32_t noxtls_slhdsa_signature_len(noxtls_slhdsa_param_t param);
```

Returns the signature length in bytes, or `0` for an unsupported parameter.

### `noxtls_slhdsa_security_category`

```c
uint32_t noxtls_slhdsa_security_category(noxtls_slhdsa_param_t param);
```

Returns the NIST security category (1, 3 or 5), or `0` for an unsupported parameter.

### `noxtls_slhdsa_is_sha2`

```c
uint8_t noxtls_slhdsa_is_sha2(noxtls_slhdsa_param_t param);
```

Returns `1` for a SHA-2 parameter set and `0` for a SHAKE parameter set or an unsupported parameter.

### `noxtls_slhdsa_is_small`

```c
uint8_t noxtls_slhdsa_is_small(noxtls_slhdsa_param_t param);
```

Returns `1` for an `S` (small signature) parameter set and `0` for an `F` parameter set or an unsupported parameter.

### `noxtls_slhdsa_keygen`

```c
noxtls_return_t noxtls_slhdsa_keygen(noxtls_slhdsa_param_t param,
                                     uint8_t *public_key,
                                     uint8_t *secret_key);
```

Generates a key pair (FIPS 205 slh_keygen). The seeds come from the DRBG.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | One of the twelve parameter sets. |
| `public_key` | out | Receives `noxtls_slhdsa_public_key_len(param)` bytes. |
| `secret_key` | out | Receives `noxtls_slhdsa_secret_key_len(param)` bytes. Wipe it when you no longer need it. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | Both keys were written. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| other | An error from the DRBG or the hash functions. |

### `noxtls_slhdsa_keygen_from_seed`

```c
noxtls_return_t noxtls_slhdsa_keygen_from_seed(noxtls_slhdsa_param_t param,
                                               const uint8_t *sk_seed,
                                               const uint8_t *sk_prf,
                                               const uint8_t *pk_seed,
                                               uint8_t *public_key,
                                               uint8_t *secret_key);
```

Deterministic key generation (FIPS 205 slh_keygen_internal) from the three seeds SK.seed, SK.prf and PK.seed. Each seed is 16, 24 or 32 bytes, as the size table shows. Use it for known-answer tests or to derive a key pair from seeds that you manage yourself. For a real key, `sk_seed` and `sk_prf` must be random and secret. The return codes match `noxtls_slhdsa_keygen`.

### `noxtls_slhdsa_sign`

```c
noxtls_return_t noxtls_slhdsa_sign(noxtls_slhdsa_param_t param,
                                   const uint8_t *secret_key,
                                   const uint8_t *noxtls_message,
                                   uint32_t message_len,
                                   uint8_t *signature,
                                   uint32_t *signature_len);
```

Signs a message with the pure FIPS 205 interface (slh_sign) and an empty context string. Signing is hedged: each call draws fresh randomness from the DRBG, so two signatures of the same message differ.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | Parameter set of `secret_key`. |
| `secret_key` | in | Secret key, `noxtls_slhdsa_secret_key_len(param)` bytes. |
| `noxtls_message` | in | Message bytes. May be `NULL` only when `message_len` is `0`. |
| `message_len` | in | Length of the message. |
| `signature` | out | Receives the signature. |
| `signature_len` | in, out | On input the capacity of `signature`, at least `noxtls_slhdsa_signature_len(param)`. On success the signature length. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The signature was written. |
| `NOXTLS_RETURN_NULL` | A required pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| `NOXTLS_RETURN_INVALID_BLOCK_SIZE` | `*signature_len` is smaller than the signature. |
| other | An error from the DRBG or the hash functions. |

### `noxtls_slhdsa_sign_ctx`

```c
noxtls_return_t noxtls_slhdsa_sign_ctx(noxtls_slhdsa_param_t param,
                                       const uint8_t *secret_key,
                                       const uint8_t *noxtls_message,
                                       uint32_t message_len,
                                       const uint8_t *ctx,
                                       uint32_t ctx_len,
                                       uint8_t *signature,
                                       uint32_t *signature_len);
```

Same as `noxtls_slhdsa_sign` with a context string of 0 to 255 bytes that binds the signature to a use. `ctx` may be `NULL` when `ctx_len` is `0`. In addition to the codes above, a `ctx_len` over 255 returns `NOXTLS_RETURN_INVALID_PARAM` and a `NULL` context with a length that is not zero returns `NOXTLS_RETURN_NULL`.

### `noxtls_slhdsa_verify`

```c
noxtls_return_t noxtls_slhdsa_verify(noxtls_slhdsa_param_t param,
                                     const uint8_t *public_key,
                                     const uint8_t *noxtls_message,
                                     uint32_t message_len,
                                     const uint8_t *signature,
                                     uint32_t signature_len);
```

Verifies a signature made with an empty context string (FIPS 205 slh_verify).

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | Parameter set of `public_key`. |
| `public_key` | in | Public key, `noxtls_slhdsa_public_key_len(param)` bytes. |
| `noxtls_message` | in | Message bytes. May be `NULL` only when `message_len` is `0`. |
| `message_len` | in | Length of the message. |
| `signature` | in | Signature to check. |
| `signature_len` | in | Length of `signature`. Must equal `noxtls_slhdsa_signature_len(param)`. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The signature is valid. |
| `NOXTLS_RETURN_FAILED` | The signature is not valid, or `signature_len` is wrong. |
| `NOXTLS_RETURN_NULL` | A required pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |

Treat every code other than `NOXTLS_RETURN_SUCCESS` as a rejected signature.

### `noxtls_slhdsa_verify_ctx`

```c
noxtls_return_t noxtls_slhdsa_verify_ctx(noxtls_slhdsa_param_t param,
                                         const uint8_t *public_key,
                                         const uint8_t *noxtls_message,
                                         uint32_t message_len,
                                         const uint8_t *ctx,
                                         uint32_t ctx_len,
                                         const uint8_t *signature,
                                         uint32_t signature_len);
```

Same as `noxtls_slhdsa_verify` with a context string. `ctx` and `ctx_len` must match the values used for signing.

### `noxtls_slhdsa_sign_internal`

```c
noxtls_return_t noxtls_slhdsa_sign_internal(noxtls_slhdsa_param_t param,
                                            const uint8_t *secret_key,
                                            const uint8_t *noxtls_message,
                                            uint32_t message_len,
                                            const uint8_t *addrnd,
                                            uint8_t *signature,
                                            uint32_t *signature_len);
```

FIPS 205 slh_sign_internal over a formatted message that you build yourself. `addrnd` is the optional randomness, one seed length long. Pass `NULL` for the deterministic variant. Use this function for ACVP testing. Application code should call `noxtls_slhdsa_sign` or `noxtls_slhdsa_sign_ctx`.

### `noxtls_slhdsa_verify_internal`

```c
noxtls_return_t noxtls_slhdsa_verify_internal(noxtls_slhdsa_param_t param,
                                              const uint8_t *public_key,
                                              const uint8_t *noxtls_message,
                                              uint32_t message_len,
                                              const uint8_t *signature,
                                              uint32_t signature_len);
```

FIPS 205 slh_verify_internal. The counterpart of `noxtls_slhdsa_sign_internal`.

## TLS 1.3 and X.509

With `NOXTLS_FEATURE_SLH_DSA` enabled, TLS 1.3 can sign CertificateVerify with SLH-DSA and X.509 can verify SLH-DSA certificate signatures. The TLS signature schemes use private-use code points, `TLS_SIGSCHEME_SLHDSA_SHA2_128S` (`0xFEC0`) to `TLS_SIGSCHEME_SLHDSA_SHAKE_256F` (`0xFECB`), so both peers must agree on this mapping. See [TLS 1.3 PQC](./tls13_pqc.md).

A handshake that carries an SLH-DSA signature needs handshake buffers that hold it. The largest signature is 49,856 bytes. See [Memory usage](../memory-usage.md).

## Security notes

- SLH-DSA is stateless. You can sign from several devices or restore a key from backup without the reuse risk that LMS and XMSS have.
- The tests in the repository are functional tests. They are not a FIPS validation, so do not claim one on the strength of them.
- Keep secret keys in protected storage and wipe RAM copies with `noxtls_secure_zero()`.
- Use a context string to separate uses of one key.

## See also

- [Post-quantum overview](../quantum-crypto.md)
- [ML-DSA](./mldsa.md), [Falcon](./falcon.md), [LMS and HSS](./lms.md), [XMSS](./xmss.md)
- [Return codes](./return_codes.md)

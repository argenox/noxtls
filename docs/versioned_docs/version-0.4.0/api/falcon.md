---
title: Falcon
description: "NoxTLS Falcon-512 and Falcon-1024 signature API: key generation, signing, verification, buffer sizes and caller-supplied workspaces."
keywords:
  - noxtls
  - falcon
  - fn-dsa
  - post-quantum signatures
---

# Falcon

Falcon is a lattice-based signature scheme with small signatures and public keys. NoxTLS implements Falcon-512 and Falcon-1024 from the round 3 specification and produces the fixed-length padded signature format.

Header: `pkc/falcon/noxtls_falcon.h`.

## Purpose

Use Falcon when signature and public key size matter more than signing cost, for example when a signature has to fit in one radio frame. Verification uses integer arithmetic only and needs about 3 KiB of working memory. Signing and key generation use floating-point arithmetic and tens of KiB of working memory.

NIST selected Falcon for standardization as FN-DSA. The FIPS standard is pending, so the encodings in this release follow the round 3 specification. If you need a standardized signature today, use [ML-DSA](./mldsa.md) or [SLH-DSA](./slhdsa.md).

## Enablement

| Item | Value |
| --- | --- |
| CMake option | `-DNOXTLS_CFG_FEATURE_FALCON=ON` (default `OFF`) |
| Config macro | `NOXTLS_FEATURE_FALCON` |
| Requires | `NOXTLS_CFG_FEATURE_PKC`, `NOXTLS_CFG_FEATURE_BIGNUM` |
| Excluded by | the `cnsa2_tls13` profile, which turns Falcon off |

```bash
cmake -S . -B build -DNOXTLS_CFG_FEATURE_FALCON=ON
cmake --build build
```

## Parameter sets and sizes

All sizes are in bytes. The key and signature sizes are exact: every key and every signature of a parameter set has this length.

| Parameter | Public key | Secret key | Signature | NIST category |
| --- | ---: | ---: | ---: | ---: |
| `NOXTLS_FALCON_512` | 897 | 1281 | 666 | 1 |
| `NOXTLS_FALCON_1024` | 1793 | 2305 | 1280 | 5 |

Compile-time maximums for static buffers:

| Macro | Value |
| --- | ---: |
| `NOXTLS_FALCON_MAX_PUBLIC_KEY_LEN` | 1793 |
| `NOXTLS_FALCON_MAX_SECRET_KEY_LEN` | 2305 |
| `NOXTLS_FALCON_MAX_SIGNATURE_LEN` | 1577 |

`NOXTLS_FALCON_NONE` (value 0) is not a parameter set. Every function rejects it.

## Working memory

Each operation needs a workspace. The values come from the three `*_workspace_len` functions and include alignment slack, so any buffer of that size works whatever its alignment.

| Parameter | Key generation | Sign | Verify |
| --- | ---: | ---: | ---: |
| `NOXTLS_FALCON_512` | 44,040 | 41,552 | 3,080 |
| `NOXTLS_FALCON_1024` | 88,072 | 82,512 | 6,152 |

The plain functions (`noxtls_falcon_keygen`, `noxtls_falcon_sign`, `noxtls_falcon_verify`) allocate the workspace with `NOXTLS_MALLOC` and free it before they return. The `_ex` functions take a caller buffer instead, so you can run Falcon with no heap. The library wipes the workspace before it returns in both cases.

## Example

This program generates a Falcon-512 key pair, signs a message and verifies the signature. It uses one static workspace for all three operations and does not allocate. It compiles against the 0.4.0 headers with `NOXTLS_CFG_FEATURE_FALCON=ON`.

```c
#include <stdint.h>
#include <stdio.h>
#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "pkc/falcon/noxtls_falcon.h"

int main(void)
{
    const noxtls_falcon_param_t param = NOXTLS_FALCON_512;
    static const uint8_t message[] = "release manifest";
    static uint8_t pk[NOXTLS_FALCON_MAX_PUBLIC_KEY_LEN];
    static uint8_t sk[NOXTLS_FALCON_MAX_SECRET_KEY_LEN];
    static uint8_t sig[NOXTLS_FALCON_MAX_SIGNATURE_LEN];
    /* One buffer sized for key generation, the largest of the three operations. */
    static uint64_t workspace[(44040U + 7U) / 8U];
    uint32_t sig_len = sizeof(sig);
    noxtls_return_t rc;

    if(noxtls_falcon_keygen_workspace_len(param) > sizeof(workspace)) {
        return 1;
    }

    /* Key lengths must be exact, so query them. */
    rc = noxtls_falcon_keygen_ex(param,
                                 pk, noxtls_falcon_public_key_len(param),
                                 sk, noxtls_falcon_secret_key_len(param),
                                 workspace, sizeof(workspace));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("keygen failed: %d\n", (int)rc);
        return 1;
    }

    /* sig_len is capacity in, length out. */
    rc = noxtls_falcon_sign_ex(param, sk, message, (uint32_t)sizeof(message) - 1U,
                               sig, &sig_len, workspace, sizeof(workspace));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("sign failed: %d\n", (int)rc);
        return 1;
    }

    rc = noxtls_falcon_verify_ex(param, pk, message, (uint32_t)sizeof(message) - 1U,
                                 sig, sig_len, workspace, sizeof(workspace));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("verify failed: %d\n", (int)rc);
        return 1;
    }
    printf("Falcon-512 signature verified (%u bytes)\n", (unsigned)sig_len);

    noxtls_secure_zero(sk, sizeof(sk));
    return 0;
}
```

Link the program with the CMake targets `noxtls_pkc`, `noxtls_drbg`, `noxtls_hash`, `noxtls_encryption` and `noxtls_common`.

## Functions

All buffers are owned by the caller. The library keeps no pointer after a call returns. Input and output buffers must not overlap.

### `noxtls_falcon_public_key_len`

```c
uint32_t noxtls_falcon_public_key_len(noxtls_falcon_param_t param);
```

Returns the public key length in bytes, or `0` for an unsupported parameter.

### `noxtls_falcon_secret_key_len`

```c
uint32_t noxtls_falcon_secret_key_len(noxtls_falcon_param_t param);
```

Returns the secret key length in bytes, or `0` for an unsupported parameter.

### `noxtls_falcon_signature_len`

```c
uint32_t noxtls_falcon_signature_len(noxtls_falcon_param_t param);
```

Returns the padded signature length in bytes, or `0` for an unsupported parameter.

### `noxtls_falcon_keygen_workspace_len`

```c
uint32_t noxtls_falcon_keygen_workspace_len(noxtls_falcon_param_t param);
```

Returns the workspace size that `noxtls_falcon_keygen_ex` needs, or `0` for an unsupported parameter.

### `noxtls_falcon_sign_workspace_len`

```c
uint32_t noxtls_falcon_sign_workspace_len(noxtls_falcon_param_t param);
```

Returns the workspace size that `noxtls_falcon_sign_ex` needs (`80 * n + 592` bytes, where `n` is 512 or 1024), or `0` for an unsupported parameter.

### `noxtls_falcon_verify_workspace_len`

```c
uint32_t noxtls_falcon_verify_workspace_len(noxtls_falcon_param_t param);
```

Returns the workspace size that `noxtls_falcon_verify_ex` needs (`6 * n + 8` bytes), or `0` for an unsupported parameter.

### `noxtls_falcon_keygen`

```c
noxtls_return_t noxtls_falcon_keygen(noxtls_falcon_param_t param,
                                     uint8_t *public_key,
                                     uint32_t public_key_len,
                                     uint8_t *secret_key,
                                     uint32_t secret_key_len);
```

Generates a key pair. The seed comes from the configured entropy source.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | `NOXTLS_FALCON_512` or `NOXTLS_FALCON_1024`. |
| `public_key` | out | Receives the serialized public key. |
| `public_key_len` | in | Must equal `noxtls_falcon_public_key_len(param)`. |
| `secret_key` | out | Receives the serialized secret key. Wipe it when you no longer need it. |
| `secret_key_len` | in | Must equal `noxtls_falcon_secret_key_len(param)`. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | Both keys were written. |
| `NOXTLS_RETURN_NULL` | `public_key` or `secret_key` is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| `NOXTLS_RETURN_INVALID_BLOCK_SIZE` | A key length is not the exact length for `param`. |
| `NOXTLS_RETURN_NOT_ENOUGH_ENTROPY` | The entropy source failed. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | The internal workspace allocation failed. |
| `NOXTLS_RETURN_FAILED` | No valid key pair was found within the bounded retry loop. |

### `noxtls_falcon_keygen_ex`

```c
noxtls_return_t noxtls_falcon_keygen_ex(noxtls_falcon_param_t param,
                                        uint8_t *public_key,
                                        uint32_t public_key_len,
                                        uint8_t *secret_key,
                                        uint32_t secret_key_len,
                                        void *workspace,
                                        uint32_t workspace_len);
```

Same as `noxtls_falcon_keygen`, with a caller workspace.

| Parameter | Direction | Description |
| --- | --- | --- |
| `workspace` | scratch | Buffer of at least `noxtls_falcon_keygen_workspace_len(param)` bytes, or `NULL` to allocate internally. Wiped before return. |
| `workspace_len` | in | Size of `workspace`. Ignored when `workspace` is `NULL`. |

Returns the codes of `noxtls_falcon_keygen`. `NOXTLS_RETURN_INVALID_BLOCK_SIZE` also means that `workspace_len` is too small.

### `noxtls_falcon_sign`

```c
noxtls_return_t noxtls_falcon_sign(noxtls_falcon_param_t param,
                                   const uint8_t *secret_key,
                                   const uint8_t *message,
                                   uint32_t message_len,
                                   uint8_t *signature,
                                   uint32_t *signature_len);
```

Signs a message. Signing is randomized: each call draws a fresh 40-byte salt, so two signatures of the same message differ.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | Parameter set of `secret_key`. |
| `secret_key` | in | Serialized secret key, `noxtls_falcon_secret_key_len(param)` bytes. |
| `message` | in | Message bytes. May be `NULL` only when `message_len` is `0`. |
| `message_len` | in | Length of `message`. |
| `signature` | out | Receives the signature. |
| `signature_len` | in, out | On input the capacity of `signature`, at least `noxtls_falcon_signature_len(param)`. On success the signature length. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The signature was written. |
| `NOXTLS_RETURN_NULL` | A required pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| `NOXTLS_RETURN_INVALID_BLOCK_SIZE` | `*signature_len` is smaller than the signature. |
| `NOXTLS_RETURN_BAD_DATA` | The secret key is malformed, or it decodes but does not satisfy the NTRU equation `f*G - g*F = q`. |
| `NOXTLS_RETURN_NOT_ENOUGH_ENTROPY` | The entropy source failed. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | The internal workspace allocation failed. |
| `NOXTLS_RETURN_FAILED` | No acceptable short signature was produced within the retry limit. |

On any failure the first `noxtls_falcon_signature_len(param)` bytes of `signature` are zeroed.

### `noxtls_falcon_sign_ex`

```c
noxtls_return_t noxtls_falcon_sign_ex(noxtls_falcon_param_t param,
                                      const uint8_t *secret_key,
                                      const uint8_t *message,
                                      uint32_t message_len,
                                      uint8_t *signature,
                                      uint32_t *signature_len,
                                      void *workspace,
                                      uint32_t workspace_len);
```

Same as `noxtls_falcon_sign`, with a caller workspace of at least `noxtls_falcon_sign_workspace_len(param)` bytes. Pass `NULL` to allocate internally. `NOXTLS_RETURN_INVALID_BLOCK_SIZE` also means that `workspace_len` is too small.

### `noxtls_falcon_verify`

```c
noxtls_return_t noxtls_falcon_verify(noxtls_falcon_param_t param,
                                     const uint8_t *public_key,
                                     const uint8_t *message,
                                     uint32_t message_len,
                                     const uint8_t *signature,
                                     uint32_t signature_len);
```

Verifies a signature.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | Parameter set of `public_key`. |
| `public_key` | in | Serialized public key, `noxtls_falcon_public_key_len(param)` bytes. |
| `message` | in | Message bytes. May be `NULL` only when `message_len` is `0`. |
| `message_len` | in | Length of `message`. |
| `signature` | in | Signature to check. |
| `signature_len` | in | Must equal `noxtls_falcon_signature_len(param)`. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The signature is valid. |
| `NOXTLS_RETURN_FAILED` | The signature is well formed but does not verify. |
| `NOXTLS_RETURN_BAD_DATA` | The signature has the wrong length or header, or the signature or public key is malformed. |
| `NOXTLS_RETURN_NULL` | A required pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | The internal workspace allocation failed. |

Treat every code other than `NOXTLS_RETURN_SUCCESS` as a rejected signature.

### `noxtls_falcon_verify_ex`

```c
noxtls_return_t noxtls_falcon_verify_ex(noxtls_falcon_param_t param,
                                        const uint8_t *public_key,
                                        const uint8_t *message,
                                        uint32_t message_len,
                                        const uint8_t *signature,
                                        uint32_t signature_len,
                                        void *workspace,
                                        uint32_t workspace_len);
```

Same as `noxtls_falcon_verify`, with a caller workspace of at least `noxtls_falcon_verify_workspace_len(param)` bytes. Pass `NULL` to allocate internally. `NOXTLS_RETURN_INVALID_BLOCK_SIZE` means that `workspace_len` is too small.

## TLS 1.3 and X.509

With `NOXTLS_FEATURE_FALCON` enabled, TLS 1.3 can sign CertificateVerify with Falcon:

- `noxtls_tls13_set_server_private_falcon()` sets the server key.
- `tls13_set_client_cert_falcon()` sets the client certificate and key.

The signature schemes use private-use code points, `TLS_SIGSCHEME_FALCON512` (`0xFECC`) and `TLS_SIGSCHEME_FALCON1024` (`0xFECD`), so both peers must be NoxTLS or agree on this mapping. See [TLS 1.3 PQC](./tls13_pqc.md).

## Security notes

- Signing uses IEEE-754 binary64 arithmetic on the secret key. On a core with no double-precision FPU (Cortex-M0, M3, M4 and M33, or RV32 without the D extension) the compiler runtime emulates it, and the instruction count then depends on operand values. A local timing or power observer can learn key information from that. Define `NOXTLS_FALCON_REQUIRE_HW_DOUBLE=1` to make such a build fail at compile time, and sign with ML-DSA or SLH-DSA on those cores.
- Verification uses integers only and is not affected by the note above.
- The secret key is long-term material. Keep it in protected storage and wipe RAM copies with `noxtls_secure_zero()`.
- Key generation and signing need a seeded entropy source. See [DRBG](./drbg.md).

## See also

- [Post-quantum overview](../quantum-crypto.md)
- [ML-DSA](./mldsa.md), [SLH-DSA](./slhdsa.md), [LMS and HSS](./lms.md), [XMSS](./xmss.md)
- [Return codes](./return_codes.md)

---
title: ML-DSA
description: "NoxTLS ML-DSA (FIPS 204) signature API: parameter sets, buffer and workspace sizes, context strings, HashML-DSA, return codes and a complete example."
keywords:
  - noxtls
  - ml-dsa
  - fips 204
  - post-quantum signatures
---

# ML-DSA

ML-DSA is the lattice-based signature scheme standardized in NIST FIPS 204. NoxTLS implements ML-DSA-44, ML-DSA-65 and ML-DSA-87.

Header: `pkc/mldsa/noxtls_mldsa.h`.

## Purpose

Use ML-DSA to sign and verify messages, firmware manifests and certificates with a post-quantum algorithm. TLS 1.3 uses it for CertificateVerify and X.509 uses it for certificate signatures. See [TLS 1.3 PQC](./tls13_pqc.md) and [Certificates](./certs.md).

## Enablement

| Item | Value |
| --- | --- |
| CMake option | `-DNOXTLS_CFG_FEATURE_ML_DSA=ON` (default `OFF`) |
| Config macro | `NOXTLS_FEATURE_ML_DSA` |
| Requires | `NOXTLS_CFG_FEATURE_PKC` (checked by `noxtls_check_config.h`) |
| Profiles | The `cnsa2_tls13` profile turns ML-DSA on. |

```bash
cmake -S . -B build -DNOXTLS_CFG_FEATURE_ML_DSA=ON
cmake --build build
```

## Parameter sets and sizes

All sizes are in bytes. Every signature of a parameter set has the same length.

| Parameter | NIST category | Public key | Secret key | Signature |
| --- | ---: | ---: | ---: | ---: |
| `NOXTLS_MLDSA_44` | 2 | 1312 | 2560 | 2420 |
| `NOXTLS_MLDSA_65` | 3 | 1952 | 4032 | 3309 |
| `NOXTLS_MLDSA_87` | 5 | 2592 | 4896 | 4627 |

| Macro | Value | Use |
| --- | ---: | --- |
| `NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN` | 2592 | Largest public key |
| `NOXTLS_MLDSA_MAX_SECRET_KEY_LEN` | 4896 | Largest secret key |
| `NOXTLS_MLDSA_MAX_SIGNATURE_LEN` | 4627 | Largest signature |
| `NOXTLS_MLDSA_SEED_LEN` | 32 | Key generation seed |
| `NOXTLS_MLDSA_RND_LEN` | 32 | Signing randomness |
| `NOXTLS_MLDSA_MAX_CONTEXT_LEN` | 255 | Longest context string |
| `NOXTLS_MLDSA_MAX_WORKSPACE_LEN` | 11264 | Largest workspace (ML-DSA-87 sign) |

`NOXTLS_MLDSA_NONE` (value 0) is not a parameter set. Every function rejects it.

## Working memory

Each operation needs a workspace. The plain functions (`noxtls_mldsa_keygen`, `noxtls_mldsa_sign`, `noxtls_mldsa_verify`) allocate it with `NOXTLS_MALLOC` and free it before they return. The `_ex` and `_internal` functions take a `ws` argument: pass a buffer to run with no heap, or `NULL` to let the library allocate exactly what the operation needs. The workspace is wiped before return in both cases.

| Parameter | Key generation | Sign | Verify | `noxtls_mldsa_workspace_len` |
| --- | ---: | ---: | ---: | ---: |
| `NOXTLS_MLDSA_44` | 3,072 | 7,168 | 7,168 | 7,168 |
| `NOXTLS_MLDSA_65` | 3,072 | 9,216 | 8,192 | 9,216 |
| `NOXTLS_MLDSA_87` | 3,072 | 11,264 | 10,240 | 11,264 |

A caller workspace must be aligned to 4 bytes. `noxtls_mldsa_workspace_len(param)` returns a size that covers every operation of the parameter set.

## Example

This program generates an ML-DSA-65 key pair, signs a message with a context string and verifies the signature. It uses one static workspace and does not allocate. It compiles against the 0.4.0 headers with `NOXTLS_CFG_FEATURE_ML_DSA=ON`.

```c
#include <stdint.h>
#include <stdio.h>
#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "pkc/mldsa/noxtls_mldsa.h"

int main(void)
{
    const noxtls_mldsa_param_t param = NOXTLS_MLDSA_65;
    static const uint8_t message[] = "firmware image digest";
    static const uint8_t context[] = "example.v1";
    static uint8_t pk[NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN];
    static uint8_t sk[NOXTLS_MLDSA_MAX_SECRET_KEY_LEN];
    static uint8_t sig[NOXTLS_MLDSA_MAX_SIGNATURE_LEN];
    /* uint32_t storage gives the 4-byte alignment the workspace needs. */
    static uint32_t workspace[NOXTLS_MLDSA_MAX_WORKSPACE_LEN / 4U];
    uint32_t sig_len = sizeof(sig);
    noxtls_return_t rc;

    /* seed == NULL: draw the key seed from the DRBG. */
    rc = noxtls_mldsa_keygen_ex(param, NULL, pk, sk, workspace, sizeof(workspace));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("keygen failed: %d\n", (int)rc);
        return 1;
    }

    /* rnd == NULL: hedged signing. sig_len is capacity in, length out. */
    rc = noxtls_mldsa_sign_ex(param, sk,
                              message, (uint32_t)sizeof(message) - 1U,
                              context, (uint32_t)sizeof(context) - 1U,
                              NULL, sig, &sig_len,
                              workspace, sizeof(workspace));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("sign failed: %d\n", (int)rc);
        return 1;
    }

    rc = noxtls_mldsa_verify_ex(param, pk,
                                message, (uint32_t)sizeof(message) - 1U,
                                context, (uint32_t)sizeof(context) - 1U,
                                sig, sig_len,
                                workspace, sizeof(workspace));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("verify failed: %d\n", (int)rc);
        return 1;
    }
    printf("ML-DSA-65 signature verified (%u bytes)\n", (unsigned)sig_len);

    noxtls_secure_zero(sk, sizeof(sk));
    return 0;
}
```

Link the program with the CMake targets `noxtls_pkc`, `noxtls_drbg`, `noxtls_hash`, `noxtls_encryption` and `noxtls_common`.

If you do not need a context string or a static workspace, the three plain functions are shorter: `noxtls_mldsa_keygen(param, pk, sk)`, `noxtls_mldsa_sign(param, sk, msg, msg_len, sig, &sig_len)` and `noxtls_mldsa_verify(param, pk, msg, msg_len, sig, sig_len)`.

## Functions

All buffers are owned by the caller. The library keeps no pointer after a call returns. Key buffers have no length argument: the functions read and write exactly the length for `param`.

### Return codes shared by the signing and verification functions

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | Sign: the signature was written. Verify: the signature is valid. |
| `NOXTLS_RETURN_FAILED` | Verify: the signature is not valid. |
| `NOXTLS_RETURN_NULL` | A required pointer is `NULL`, or a message or context pointer is `NULL` with a length that is not zero. |
| `NOXTLS_RETURN_INVALID_PARAM` | Unsupported `param`; context longer than 255 bytes; sign: `*signature_len` smaller than the signature; verify: `signature_len` not equal to the signature length; caller workspace not 4-byte aligned. |
| `NOXTLS_RETURN_INVALID_BLOCK_SIZE` | The caller workspace is too small. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | The internal workspace allocation failed. |
| other | Sign: an error from the DRBG when `rnd` is `NULL`. |

Treat every code other than `NOXTLS_RETURN_SUCCESS` from a verify function as a rejected signature.

### `noxtls_mldsa_public_key_len`

```c
uint32_t noxtls_mldsa_public_key_len(noxtls_mldsa_param_t param);
```

Returns the public key length in bytes, or `0` for an unsupported parameter.

### `noxtls_mldsa_secret_key_len`

```c
uint32_t noxtls_mldsa_secret_key_len(noxtls_mldsa_param_t param);
```

Returns the secret key length in bytes, or `0` for an unsupported parameter.

### `noxtls_mldsa_signature_len`

```c
uint32_t noxtls_mldsa_signature_len(noxtls_mldsa_param_t param);
```

Returns the signature length in bytes, or `0` for an unsupported parameter.

### `noxtls_mldsa_workspace_len`

```c
uint32_t noxtls_mldsa_workspace_len(noxtls_mldsa_param_t param);
```

Returns a workspace size in bytes that covers key generation, signing and verification for `param`: 7168, 9216 or 11264. Returns `0` for an unsupported parameter.

### `noxtls_mldsa_keygen`

```c
noxtls_return_t noxtls_mldsa_keygen(noxtls_mldsa_param_t param,
                                    uint8_t *public_key,
                                    uint8_t *secret_key);
```

Generates a key pair with a seed from the DRBG and an internal workspace. Same as `noxtls_mldsa_keygen_ex(param, NULL, public_key, secret_key, NULL, 0)`.

### `noxtls_mldsa_keygen_ex`

```c
noxtls_return_t noxtls_mldsa_keygen_ex(noxtls_mldsa_param_t param,
                                       const uint8_t *seed,
                                       uint8_t *public_key,
                                       uint8_t *secret_key,
                                       void *ws,
                                       uint32_t ws_len);
```

Generates a key pair (FIPS 204 ML-DSA.KeyGen).

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | `NOXTLS_MLDSA_44`, `NOXTLS_MLDSA_65` or `NOXTLS_MLDSA_87`. |
| `seed` | in | 32-byte seed for deterministic generation (KeyGen_internal), or `NULL` to draw the seed from the DRBG. A caller seed must be random and secret. |
| `public_key` | out | Receives `noxtls_mldsa_public_key_len(param)` bytes. |
| `secret_key` | out | Receives `noxtls_mldsa_secret_key_len(param)` bytes. Zeroed on failure. Wipe it when you no longer need it. |
| `ws` | scratch | Workspace of at least 3072 bytes, 4-byte aligned, or `NULL` to allocate internally. |
| `ws_len` | in | Size of `ws`. |

Returns `NOXTLS_RETURN_SUCCESS`, `NOXTLS_RETURN_NULL` (a key pointer is `NULL`), `NOXTLS_RETURN_INVALID_PARAM` (unsupported `param` or misaligned workspace), `NOXTLS_RETURN_INVALID_BLOCK_SIZE` (workspace too small), `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`, or an error from the DRBG.

### `noxtls_mldsa_sign`

```c
noxtls_return_t noxtls_mldsa_sign(noxtls_mldsa_param_t param,
                                  const uint8_t *secret_key,
                                  const uint8_t *noxtls_message,
                                  uint32_t message_len,
                                  uint8_t *signature,
                                  uint32_t *signature_len);
```

Signs a message with an empty context string, hedged randomness and an internal workspace. `signature_len` is the capacity of `signature` on input and the signature length on output.

### `noxtls_mldsa_sign_ex`

```c
noxtls_return_t noxtls_mldsa_sign_ex(noxtls_mldsa_param_t param,
                                     const uint8_t *secret_key,
                                     const uint8_t *message,
                                     uint32_t message_len,
                                     const uint8_t *ctx,
                                     uint32_t ctx_len,
                                     const uint8_t *rnd,
                                     uint8_t *signature,
                                     uint32_t *signature_len,
                                     void *ws,
                                     uint32_t ws_len);
```

Signs a message (FIPS 204 ML-DSA.Sign, the pure variant) with a context string.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | Parameter set of `secret_key`. |
| `secret_key` | in | Secret key, `noxtls_mldsa_secret_key_len(param)` bytes. |
| `message` | in | Message bytes. May be `NULL` only when `message_len` is `0`. |
| `message_len` | in | Length of `message`. |
| `ctx` | in | Context string that binds the signature to a use. May be `NULL` when `ctx_len` is `0`. |
| `ctx_len` | in | 0 to 255. |
| `rnd` | in | `NULL` for hedged signing (32 bytes from the DRBG). 32 caller bytes otherwise. 32 zero bytes give the deterministic variant. |
| `signature` | out | Receives the signature. |
| `signature_len` | in, out | On input the capacity of `signature`, at least `noxtls_mldsa_signature_len(param)`. On success the signature length. |
| `ws` | scratch | Workspace, 4-byte aligned, at least the sign size in the table above, or `NULL`. |
| `ws_len` | in | Size of `ws`. |

Return codes: see the shared table.

### `noxtls_mldsa_verify`

```c
noxtls_return_t noxtls_mldsa_verify(noxtls_mldsa_param_t param,
                                    const uint8_t *public_key,
                                    const uint8_t *noxtls_message,
                                    uint32_t message_len,
                                    const uint8_t *signature,
                                    uint32_t signature_len);
```

Verifies a signature made with an empty context string. Uses an internal workspace.

### `noxtls_mldsa_verify_ex`

```c
noxtls_return_t noxtls_mldsa_verify_ex(noxtls_mldsa_param_t param,
                                       const uint8_t *public_key,
                                       const uint8_t *message,
                                       uint32_t message_len,
                                       const uint8_t *ctx,
                                       uint32_t ctx_len,
                                       const uint8_t *signature,
                                       uint32_t signature_len,
                                       void *ws,
                                       uint32_t ws_len);
```

Verifies a signature (FIPS 204 ML-DSA.Verify, the pure variant) with a context string. `ctx` and `ctx_len` must match the values used for signing. `signature_len` must equal `noxtls_mldsa_signature_len(param)`. The other parameters match `noxtls_mldsa_sign_ex`. Return codes: see the shared table.

### `noxtls_mldsa_hash_sign_ex`

```c
noxtls_return_t noxtls_mldsa_hash_sign_ex(noxtls_mldsa_param_t param,
                                          const uint8_t *secret_key,
                                          noxtls_mldsa_prehash_t ph,
                                          const uint8_t *digest,
                                          uint32_t digest_len,
                                          const uint8_t *ctx,
                                          uint32_t ctx_len,
                                          const uint8_t *rnd,
                                          uint8_t *signature,
                                          uint32_t *signature_len,
                                          void *ws,
                                          uint32_t ws_len);
```

Signs a digest that you computed yourself (FIPS 204 HashML-DSA.Sign). Use it when the message is too large to hold in memory. `ph` names the hash and `digest_len` must be the output length of that hash.

| `ph` | Digest length |
| --- | ---: |
| `NOXTLS_MLDSA_PH_SHA2_224`, `NOXTLS_MLDSA_PH_SHA2_512_224`, `NOXTLS_MLDSA_PH_SHA3_224` | 28 |
| `NOXTLS_MLDSA_PH_SHA2_256`, `NOXTLS_MLDSA_PH_SHA2_512_256`, `NOXTLS_MLDSA_PH_SHA3_256`, `NOXTLS_MLDSA_PH_SHAKE128` | 32 |
| `NOXTLS_MLDSA_PH_SHA2_384`, `NOXTLS_MLDSA_PH_SHA3_384` | 48 |
| `NOXTLS_MLDSA_PH_SHA2_512`, `NOXTLS_MLDSA_PH_SHA3_512`, `NOXTLS_MLDSA_PH_SHAKE256` | 64 |

In addition to the shared codes, the function returns `NOXTLS_RETURN_INVALID_ALGORITHM` for an unknown `ph`, `NOXTLS_RETURN_INVALID_PARAM` for a `digest_len` that does not match `ph`, and `NOXTLS_RETURN_NULL` for a `NULL` digest.

A HashML-DSA signature does not verify with `noxtls_mldsa_verify_ex`, and a pure signature does not verify with `noxtls_mldsa_hash_verify_ex`. Signer and verifier must use the same variant.

### `noxtls_mldsa_hash_verify_ex`

```c
noxtls_return_t noxtls_mldsa_hash_verify_ex(noxtls_mldsa_param_t param,
                                            const uint8_t *public_key,
                                            noxtls_mldsa_prehash_t ph,
                                            const uint8_t *digest,
                                            uint32_t digest_len,
                                            const uint8_t *ctx,
                                            uint32_t ctx_len,
                                            const uint8_t *signature,
                                            uint32_t signature_len,
                                            void *ws,
                                            uint32_t ws_len);
```

Verifies a HashML-DSA signature over a caller-computed digest. Parameters and return codes match `noxtls_mldsa_hash_sign_ex` and the shared table.

### `noxtls_mldsa_sign_internal`

```c
noxtls_return_t noxtls_mldsa_sign_internal(noxtls_mldsa_param_t param,
                                           const uint8_t *secret_key,
                                           const uint8_t *mprime,
                                           uint32_t mprime_len,
                                           uint8_t external_mu,
                                           const uint8_t *rnd,
                                           uint8_t *signature,
                                           uint32_t *signature_len,
                                           void *ws,
                                           uint32_t ws_len);
```

FIPS 204 ML-DSA.Sign_internal over a formatted message `mprime` that you build yourself. When `external_mu` is not zero, `mprime` is a 64-byte externally computed mu value instead, and any other length returns `NOXTLS_RETURN_INVALID_PARAM`. Use this function for ACVP testing and for protocols that define their own message framing. Application code should call `noxtls_mldsa_sign_ex`.

### `noxtls_mldsa_verify_internal`

```c
noxtls_return_t noxtls_mldsa_verify_internal(noxtls_mldsa_param_t param,
                                             const uint8_t *public_key,
                                             const uint8_t *mprime,
                                             uint32_t mprime_len,
                                             uint8_t external_mu,
                                             const uint8_t *signature,
                                             uint32_t signature_len,
                                             void *ws,
                                             uint32_t ws_len);
```

FIPS 204 ML-DSA.Verify_internal. The counterpart of `noxtls_mldsa_sign_internal`.

### Deprecated test hooks

```c
void noxtls_mldsa_set_test_seed_sequence(const uint8_t *bytes, uint32_t byte_len);
void noxtls_mldsa_set_test_signing_overrides(const uint8_t *pre,
                                             uint32_t pre_len,
                                             const uint8_t *rnd,
                                             uint32_t rnd_len,
                                             uint8_t externalmu);
```

Both functions do nothing. They remain for ABI compatibility. For deterministic tests pass a seed to `noxtls_mldsa_keygen_ex` and use the `rnd` argument of the signing functions.

## Typical flow

1. Pick a parameter set. CNSA 2.0 requires ML-DSA-87.
2. Size your buffers with the `NOXTLS_MLDSA_MAX_*` macros or the length functions.
3. Generate the key pair once, in a protected environment, and store the secret key in protected storage.
4. Sign with `noxtls_mldsa_sign` or `noxtls_mldsa_sign_ex`.
5. Verify with the matching verify function and treat any code other than `NOXTLS_RETURN_SUCCESS` as a failure.

## Security notes

- Prefer hedged signing (`rnd` set to `NULL`). It protects against fault attacks and a weak random source better than the deterministic variant.
- Use a context string to separate uses of one key, for example firmware signing and log signing.
- Keep secret keys in protected storage and wipe RAM copies with `noxtls_secure_zero()`.
- In TLS, pure ML-DSA uses the IANA signature schemes `0x0904` to `0x0906`.

## See also

- [Post-quantum overview](../quantum-crypto.md)
- [SLH-DSA](./slhdsa.md), [Falcon](./falcon.md), [LMS and HSS](./lms.md), [XMSS](./xmss.md)
- [CNSA 2.0 firmware integration](../cnsa2-firmware-integration.md)
- [Return codes](./return_codes.md)

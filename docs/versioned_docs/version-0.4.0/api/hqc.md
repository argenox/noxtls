---
title: HQC Key Encapsulation
description: "NoxTLS HQC-128, HQC-192 and HQC-256 key encapsulation API, buffer sizes, memory use, and the private-use TLS 1.3 and DTLS 1.3 groups."
keywords:
  - noxtls
  - hqc
  - post-quantum
  - key encapsulation
---

# HQC Key Encapsulation

HQC is a code-based key encapsulation mechanism (KEM). Its security rests on a different hard problem than ML-KEM, which makes it a second, independent choice for post-quantum key establishment.

Header: `pkc/hqc/noxtls_hqc.h`.

## Status

- NoxTLS implements the HQC team's [v5.1.0 specification](https://pqc-hqc.org/resources.html) for all three parameter sets.
- NIST selected HQC for standardization. The FIPS standard is pending.
- TLS 1.3 and DTLS 1.3 use the private-use group code points `0xFE50` to `0xFE58`, following [draft-preussmattsson-tls-hqckem](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/03/). The draft has no assigned code points yet, so both peers must agree on this mapping.
- HQC is off by default. Enable it with `NOXTLS_CFG_FEATURE_HQC`.
- The CNSA 2.0 profile uses ML-KEM-1024 and cannot be combined with HQC.

## Purpose

Use the KEM functions to establish a 32-byte shared secret with a peer: the receiver generates a key pair, the sender encapsulates to the public key, and the receiver decapsulates the ciphertext. Use the TLS group setters to require an HQC or hybrid HQC key exchange on a TLS 1.3 or DTLS 1.3 connection.

## Enablement

| Item | Value |
| --- | --- |
| CMake option | `-DNOXTLS_CFG_FEATURE_HQC=ON` (default `OFF`) |
| Config macro | `NOXTLS_FEATURE_HQC` |
| Requires | `NOXTLS_CFG_FEATURE_PKC`, `NOXTLS_CFG_FEATURE_SHA3`, `NOXTLS_CFG_FEATURE_AES_256` (for the DRBG) |
| Target | little-endian only; the backend stops the build on a big-endian target |

```bash
cmake -S . -B build -DNOXTLS_CFG_FEATURE_HQC=ON
cmake --build build
```

A build that does not use CMake sets `NOXTLS_FEATURE_HQC=1` and compiles the four `noxtls_hqc*.c` sources in `noxtls-lib/pkc/hqc`.

## Parameter sets and sizes

All sizes are in bytes.

| Parameter | NIST category | Public key | Secret key | Ciphertext | Shared secret |
| --- | ---: | ---: | ---: | ---: | ---: |
| `NOXTLS_HQC_128` | 1 | 2,241 | 32 | 4,433 | 32 |
| `NOXTLS_HQC_192` | 3 | 4,514 | 32 | 8,978 | 32 |
| `NOXTLS_HQC_256` | 5 | 7,237 | 32 | 14,421 | 32 |

The secret key is the 32-byte compressed form (a seed) for every parameter set.

| Macro | Value | Use |
| --- | ---: | --- |
| `NOXTLS_HQC_MAX_PUBLIC_KEY_LEN` | 7237 | Largest public key |
| `NOXTLS_HQC_SECRET_KEY_LEN` | 32 | Secret key, all sets |
| `NOXTLS_HQC_MAX_CIPHERTEXT_LEN` | 14421 | Largest ciphertext |
| `NOXTLS_HQC_SHARED_SECRET_LEN` | 32 | Shared secret, all sets |
| `NOXTLS_HQC_KEY_SEED_LEN` | 32 | Seed for `noxtls_hqc_keygen_derand` |
| `NOXTLS_HQC_SALT_LEN` | 16 | Salt for `noxtls_hqc_encaps_derand` |

## Working memory

Each call makes one scratch allocation through the NoxTLS allocator (`NOXTLS_MALLOC`), wipes it and frees it before returning. The table shows the size of that allocation in bytes, measured at 0.4.0 on a 64-bit host build. Your own key, ciphertext and secret buffers and the allocator's overhead come on top.

| Parameter | Key generation | Encapsulation | Decapsulation |
| --- | ---: | ---: | ---: |
| `NOXTLS_HQC_128` | 53,184 | 57,608 | 64,280 |
| `NOXTLS_HQC_192` | 107,712 | 116,680 | 130,168 |
| `NOXTLS_HQC_256` | 172,992 | 187,400 | 209,048 |

HQC-256 decapsulation therefore needs about 204 KiB of heap. Size the heap or the static memory pool for the largest operation you run. See [Static memory](../static-memory.md).

## Example

This program runs one key exchange with HQC-128. It compiles against the 0.4.0 headers with `NOXTLS_CFG_FEATURE_HQC=ON`.

```c
#include <stdint.h>
#include <stdio.h>
#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "pkc/hqc/noxtls_hqc.h"

int main(void)
{
    const noxtls_hqc_param_t param = NOXTLS_HQC_128;
    static uint8_t pk[NOXTLS_HQC_MAX_PUBLIC_KEY_LEN];
    static uint8_t ct[NOXTLS_HQC_MAX_CIPHERTEXT_LEN];
    uint8_t sk[NOXTLS_HQC_SECRET_KEY_LEN];
    uint8_t ss_sender[NOXTLS_HQC_SHARED_SECRET_LEN];
    uint8_t ss_receiver[NOXTLS_HQC_SHARED_SECRET_LEN];
    const uint32_t pk_len = noxtls_hqc_public_key_len(param);
    const uint32_t ct_len = noxtls_hqc_ciphertext_len(param);
    noxtls_return_t rc;

    /* Receiver: generate a key pair. pk_len bytes of pk are written. */
    rc = noxtls_hqc_keygen(param, pk, sizeof(pk), sk, sizeof(sk));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("keygen failed: %d\n", (int)rc);
        return 1;
    }

    /* Sender: encapsulate to the received public key. ct_len bytes of ct are written. */
    rc = noxtls_hqc_encaps(param, pk, pk_len, ct, sizeof(ct), ss_sender, sizeof(ss_sender));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("encaps failed: %d\n", (int)rc);
        return 1;
    }

    /* Receiver: decapsulate the received ciphertext. */
    rc = noxtls_hqc_decaps(param, sk, sizeof(sk), ct, ct_len, ss_receiver, sizeof(ss_receiver));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("decaps failed: %d\n", (int)rc);
        return 1;
    }

    if(noxtls_ct_memcmp(ss_sender, ss_receiver, sizeof(ss_sender)) != 0) {
        printf("shared secrets differ\n");
        return 1;
    }
    printf("HQC-128 shared secret established\n");

    noxtls_secure_zero(sk, sizeof(sk));
    noxtls_secure_zero(ss_sender, sizeof(ss_sender));
    noxtls_secure_zero(ss_receiver, sizeof(ss_receiver));
    return 0;
}
```

Link the program with the CMake targets `noxtls_pkc`, `noxtls_drbg`, `noxtls_hash`, `noxtls_encryption` and `noxtls_common`.

Do not use the shared secret directly as a cipher key. Feed it to a KDF together with the transcript of your exchange. See [KDF](./kdf.md).

## Functions

All buffers are owned by the caller. The library keeps no pointer after a call returns. Input and output buffers must not overlap. Output parameters take a capacity: the buffer may be larger than needed, and the function writes exactly the length for the parameter set.

### `noxtls_hqc_public_key_len`

```c
uint32_t noxtls_hqc_public_key_len(noxtls_hqc_param_t param);
```

Returns the public key length in bytes, or `0` for an invalid parameter set.

### `noxtls_hqc_ciphertext_len`

```c
uint32_t noxtls_hqc_ciphertext_len(noxtls_hqc_param_t param);
```

Returns the ciphertext length in bytes, or `0` for an invalid parameter set.

### `noxtls_hqc_message_len`

```c
uint32_t noxtls_hqc_message_len(noxtls_hqc_param_t param);
```

Returns the length of the internal message that `noxtls_hqc_encaps_derand` takes: 16, 24 or 32 bytes for HQC-128, HQC-192 and HQC-256. Returns `0` for an invalid parameter set.

### `noxtls_hqc_keygen`

```c
noxtls_return_t noxtls_hqc_keygen(noxtls_hqc_param_t param,
                                  uint8_t *public_key, uint32_t public_key_capacity,
                                  uint8_t *secret_key, uint32_t secret_key_capacity);
```

Generates a key pair. The 32-byte seed comes from the DRBG.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | `NOXTLS_HQC_128`, `NOXTLS_HQC_192` or `NOXTLS_HQC_256`. |
| `public_key` | out | Receives `noxtls_hqc_public_key_len(param)` bytes. |
| `public_key_capacity` | in | Size of `public_key`, at least the public key length. |
| `secret_key` | out | Receives `NOXTLS_HQC_SECRET_KEY_LEN` (32) bytes. Wipe it when you no longer need it. |
| `secret_key_capacity` | in | Size of `secret_key`, at least 32. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | Both keys were written. |
| `NOXTLS_RETURN_NULL` | `public_key` or `secret_key` is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | An output capacity is too small, or the scratch allocation failed. |
| other | An error from the DRBG, for example a failed entropy source. |

### `noxtls_hqc_encaps`

```c
noxtls_return_t noxtls_hqc_encaps(noxtls_hqc_param_t param,
                                  const uint8_t *public_key, uint32_t public_key_len,
                                  uint8_t *ciphertext, uint32_t ciphertext_capacity,
                                  uint8_t *shared_secret, uint32_t shared_secret_capacity);
```

Encapsulates to a peer public key and produces a ciphertext and a shared secret.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | Parameter set of `public_key`. |
| `public_key` | in | Peer public key. |
| `public_key_len` | in | Received length. Must equal `noxtls_hqc_public_key_len(param)`. |
| `ciphertext` | out | Receives `noxtls_hqc_ciphertext_len(param)` bytes. Send it to the peer. |
| `ciphertext_capacity` | in | Size of `ciphertext`, at least the ciphertext length. |
| `shared_secret` | out | Receives 32 bytes. |
| `shared_secret_capacity` | in | Size of `shared_secret`, at least 32. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | Ciphertext and shared secret were written. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| `NOXTLS_RETURN_BAD_DATA` | `public_key_len` is wrong, or the unused high bits of the last public key byte are not zero. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | An output capacity is too small, or the scratch allocation failed. |
| other | An error from the DRBG. |

### `noxtls_hqc_decaps`

```c
noxtls_return_t noxtls_hqc_decaps(noxtls_hqc_param_t param,
                                  const uint8_t *secret_key, uint32_t secret_key_len,
                                  const uint8_t *ciphertext, uint32_t ciphertext_len,
                                  uint8_t *shared_secret, uint32_t shared_secret_capacity);
```

Recovers the shared secret from a ciphertext.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | Parameter set of the key pair. |
| `secret_key` | in | Own secret key. |
| `secret_key_len` | in | Must equal `NOXTLS_HQC_SECRET_KEY_LEN` (32). |
| `ciphertext` | in | Ciphertext from the peer. |
| `ciphertext_len` | in | Received length. Must equal `noxtls_hqc_ciphertext_len(param)`. |
| `shared_secret` | out | Receives 32 bytes. |
| `shared_secret_capacity` | in | Size of `shared_secret`, at least 32. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | A shared secret was written. See the note below. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| `NOXTLS_RETURN_BAD_DATA` | `secret_key_len` or `ciphertext_len` is wrong. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | `shared_secret_capacity` is too small, or the scratch allocation failed. |

Decapsulation uses implicit rejection. A ciphertext of the right length that is not valid still returns `NOXTLS_RETURN_SUCCESS` and yields a pseudorandom secret that the sender does not know. The two sides then hold different keys, and the first authenticated message fails. A success code from this function does not authenticate the peer.

### `noxtls_hqc_keygen_derand`

```c
noxtls_return_t noxtls_hqc_keygen_derand(noxtls_hqc_param_t param,
                                         const uint8_t *seed, uint32_t seed_len,
                                         uint8_t *public_key, uint32_t public_key_capacity,
                                         uint8_t *secret_key, uint32_t secret_key_capacity);
```

Deterministic key generation for key provisioning and known-answer tests. `seed` must be `NOXTLS_HQC_KEY_SEED_LEN` (32) bytes. For a real key the seed must be cryptographically random and secret. The other parameters and return codes match `noxtls_hqc_keygen`. A `NULL` seed returns `NOXTLS_RETURN_NULL` and a wrong `seed_len` returns `NOXTLS_RETURN_BAD_DATA`.

### `noxtls_hqc_encaps_derand`

```c
noxtls_return_t noxtls_hqc_encaps_derand(noxtls_hqc_param_t param,
                                         const uint8_t *public_key, uint32_t public_key_len,
                                         const uint8_t *message, uint32_t message_len,
                                         const uint8_t *salt, uint32_t salt_len,
                                         uint8_t *ciphertext, uint32_t ciphertext_capacity,
                                         uint8_t *shared_secret, uint32_t shared_secret_capacity);
```

Deterministic encapsulation for known-answer tests. `message` must be `noxtls_hqc_message_len(param)` bytes and `salt` must be `NOXTLS_HQC_SALT_LEN` (16) bytes. Both must be independent, cryptographically random values if you use this function for a real exchange. The other parameters and return codes match `noxtls_hqc_encaps`. A `NULL` message or salt returns `NOXTLS_RETURN_NULL` and a wrong length returns `NOXTLS_RETURN_BAD_DATA`.

## TLS 1.3 and DTLS 1.3 groups

HQC key exchange in TLS is opt-in per connection. Set the same group on both endpoints before the handshake. A connection configured this way must negotiate that group or the handshake fails.

| Macro | Code point | Constituents |
| --- | --- | --- |
| `TLS_NAMED_GROUP_HQCKEM128` | `0xFE50` | HQC-128 |
| `TLS_NAMED_GROUP_HQCKEM192` | `0xFE51` | HQC-192 |
| `TLS_NAMED_GROUP_HQCKEM256` | `0xFE52` | HQC-256 |
| `TLS_NAMED_GROUP_HQCKEM192X25519` | `0xFE53` | HQC-192 and X25519 |
| `TLS_NAMED_GROUP_HQCKEM256X448` | `0xFE54` | HQC-256 and X448 |
| `TLS_NAMED_GROUP_HQCKEM192MLKEM768` | `0xFE55` | HQC-192 and ML-KEM-768 |
| `TLS_NAMED_GROUP_HQCKEM256MLKEM1024` | `0xFE56` | HQC-256 and ML-KEM-1024 |
| `TLS_NAMED_GROUP_HQCKEM192MLKEM768X25519` | `0xFE57` | HQC-192, ML-KEM-768 and X25519 |
| `TLS_NAMED_GROUP_HQCKEM256MLKEM1024X448` | `0xFE58` | HQC-256, ML-KEM-1024 and X448 |

The macros are in `tls/noxtls_tls_common.h`. A hybrid group needs every constituent algorithm in the build. Enable `-DNOXTLS_CFG_FEATURE_ML_KEM=ON` for the ML-KEM hybrids.

### `noxtls_tls13_set_hqc_group`

```c
noxtls_return_t noxtls_tls13_set_hqc_group(tls13_context_t *ctx, uint16_t group);
```

Requires `group` on a TLS 1.3 or DTLS 1.3 context. Call it after the context is initialized and before the handshake starts. Pass `0` to remove the requirement.

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The group is set. |
| `NOXTLS_RETURN_NULL` | `ctx` is `NULL`. |
| `NOXTLS_RETURN_NOT_INITIALIZED` | The context has no handshake state. Initialize it first. |
| `NOXTLS_RETURN_INVALID_PARAM` | The handshake has already started, or the context is in CNSA 2.0 mode. |
| `NOXTLS_RETURN_NOT_SUPPORTED` | `group` is not an HQC group that this build supports. |

This fragment shows the call. It compiles as part of a larger program.

```c
#include "noxtls_common.h"
#include "tls/noxtls_tls_common.h"
#include "tls/noxtls_tls13.h"

/* Call on the client and on the server, after context init and before the handshake. */
noxtls_return_t app_require_hqc(tls13_context_t *ctx)
{
    return noxtls_tls13_set_hqc_group(ctx, TLS_NAMED_GROUP_HQCKEM192X25519);
}
```

### `noxtls_tls_connection_set_hqc_group`

```c
noxtls_return_t noxtls_tls_connection_set_hqc_group(noxtls_tls_connection_t *conn, uint16_t group);
```

The same setting through the [unified TLS API](./tls_unified.md). It returns `NOXTLS_RETURN_NULL` for a `NULL` connection, `NOXTLS_RETURN_INVALID_PARAM` when the handshake has started or the connection is in CNSA 2.0 mode, and `NOXTLS_RETURN_NOT_SUPPORTED` when the connection does not offer TLS 1.3 or the group is not available.

DTLS uses its normal handshake fragmentation and cookie retry for the larger key shares. An HQC-256 key share is 7,237 bytes and its ciphertext is 14,421 bytes, so the handshake buffers must hold them. See [Memory usage](../memory-usage.md).

## Testing

Three test targets cover HQC. Run them on your toolchain after you enable the feature.

| Test | What it checks |
| --- | --- |
| `pq_hqc_kat` | Known-answer vectors from the HQC team's v5.1.0 package |
| `tls13_hqc_key_exchange` | TLS 1.3 handshakes between two NoxTLS endpoints for the HQC groups |
| `dtls13_hqc_key_exchange` | The same over DTLS 1.3 |

## Security notes

- A KEM gives confidentiality only. Authenticate the exchange with a signature, a certificate or a pre-shared key. TLS does this for you.
- The private-use code points are not interoperable with other TLS stacks unless they use the same mapping. Expect the code points and possibly the wire format to change when the FIPS standard and the TLS draft are final.
- The handshake tests run between NoxTLS endpoints. Test against the peer implementation you deploy with, and review side-channel behaviour on your target hardware.
- Wipe secret keys and shared secrets with `noxtls_secure_zero()` after use.

## See also

- [Post-quantum overview](../quantum-crypto.md)
- [ML-KEM](./mlkem.md)
- [TLS 1.3 PQC](./tls13_pqc.md)
- [CNSA 2.0 integration](../cnsa2-integration.md)

---
title: ML-KEM
description: "NoxTLS ML-KEM (FIPS 203) API for post-quantum key encapsulation: parameter sets, buffer sizes, length-checked calls, return codes and a complete example."
keywords:
  - noxtls
  - ml-kem
  - fips 203
  - post-quantum
  - pqc
---

# ML-KEM

ML-KEM is the lattice-based key encapsulation mechanism standardized in NIST FIPS 203. NoxTLS implements ML-KEM-512, ML-KEM-768 and ML-KEM-1024.

Header: `pkc/mlkem/noxtls_mlkem.h`.

## Purpose

Use ML-KEM to establish a 32-byte shared secret with a peer: the receiver generates a key pair, the sender encapsulates to the public key, and the receiver decapsulates the ciphertext. TLS 1.3 uses the same functions for its ML-KEM and hybrid key shares. See [TLS 1.3 PQC](./tls13_pqc.md).

## Enablement

| Item | Value |
| --- | --- |
| CMake option | `-DNOXTLS_CFG_FEATURE_ML_KEM=ON` (default `OFF`) |
| Config macro | `NOXTLS_FEATURE_ML_KEM` |
| Requires | `NOXTLS_CFG_FEATURE_PKC` (checked by `noxtls_check_config.h`) |
| Profiles | The `cnsa2_tls13` profile turns ML-KEM on. |

```bash
cmake -S . -B build -DNOXTLS_CFG_FEATURE_ML_KEM=ON
cmake --build build
```

## Parameter sets and sizes

All sizes are in bytes. The public key is the FIPS 203 encapsulation key and the secret key is the decapsulation key.

| Parameter | NIST category | Public key | Secret key | Ciphertext | Shared secret |
| --- | ---: | ---: | ---: | ---: | ---: |
| `NOXTLS_MLKEM_512` | 1 | 800 | 1632 | 768 | 32 |
| `NOXTLS_MLKEM_768` | 3 | 1184 | 2400 | 1088 | 32 |
| `NOXTLS_MLKEM_1024` | 5 | 1568 | 3168 | 1568 | 32 |

Compile-time maximums for static buffers:

| Macro | Value |
| --- | ---: |
| `NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN` | 1568 |
| `NOXTLS_MLKEM_MAX_SECRET_KEY_LEN` | 3168 |
| `NOXTLS_MLKEM_MAX_CIPHERTEXT_LEN` | 1568 |
| `NOXTLS_MLKEM_SHARED_SECRET_LEN` | 32 |

`NOXTLS_MLKEM_NONE` (value 0) is not a parameter set. Every function rejects it.

## Working memory

The ML-KEM functions make no heap allocation of their own. Working storage is on the stack. The 0.3.15 release notes record at most about 4 KB of stack on Cortex-M4 for the post-quantum algorithms. Measure on your own target if the stack is tight.

## Example

This program runs one key exchange with ML-KEM-768. It compiles against the 0.4.0 headers with `NOXTLS_CFG_FEATURE_ML_KEM=ON`.

```c
#include <stdint.h>
#include <stdio.h>
#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "pkc/mlkem/noxtls_mlkem.h"

int main(void)
{
    const noxtls_mlkem_param_t param = NOXTLS_MLKEM_768;
    static uint8_t pk[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
    static uint8_t sk[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
    static uint8_t ct[NOXTLS_MLKEM_MAX_CIPHERTEXT_LEN];
    uint8_t ss_sender[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    uint8_t ss_receiver[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    noxtls_return_t rc;

    /* Receiver: generate a key pair and publish pk. */
    rc = noxtls_mlkem_keygen(param, pk, sk);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("keygen failed: %d\n", (int)rc);
        return 1;
    }

    /* Sender: pk arrived from the network, so pass its received length. */
    rc = noxtls_mlkem_encaps_ex(param, pk, noxtls_mlkem_public_key_len(param), ct, ss_sender);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("encaps failed: %d\n", (int)rc);
        return 1;
    }

    /* Receiver: ct arrived from the network, so pass its received length. */
    rc = noxtls_mlkem_decaps_ex(param, pk, sk, ct, noxtls_mlkem_ciphertext_len(param), ss_receiver);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("decaps failed: %d\n", (int)rc);
        return 1;
    }

    if(noxtls_ct_memcmp(ss_sender, ss_receiver, sizeof(ss_sender)) != 0) {
        printf("shared secrets differ\n");
        return 1;
    }
    printf("ML-KEM-768 shared secret established\n");

    noxtls_secure_zero(sk, sizeof(sk));
    noxtls_secure_zero(ss_sender, sizeof(ss_sender));
    noxtls_secure_zero(ss_receiver, sizeof(ss_receiver));
    return 0;
}
```

Link the program with the CMake targets `noxtls_pkc`, `noxtls_drbg`, `noxtls_hash`, `noxtls_encryption` and `noxtls_common`.

In the example the two length arguments come from the length functions because both sides run in one process. In a product, pass the number of bytes you received.

Do not use the shared secret directly as a cipher key. Feed it to a KDF together with the transcript of your exchange. See [KDF](./kdf.md).

## Functions

All buffers are owned by the caller. The library keeps no pointer after a call returns.

The functions without the `_ex` suffix take no length arguments. They read and write exactly the length for `param`, so each buffer must be at least that long. For a key or a ciphertext that came from a peer, use the `_ex` functions, which check the received length first.

### `noxtls_mlkem_public_key_len`

```c
uint32_t noxtls_mlkem_public_key_len(noxtls_mlkem_param_t param);
```

Returns the public key length in bytes, or `0` for an unsupported parameter.

### `noxtls_mlkem_secret_key_len`

```c
uint32_t noxtls_mlkem_secret_key_len(noxtls_mlkem_param_t param);
```

Returns the secret key length in bytes, or `0` for an unsupported parameter.

### `noxtls_mlkem_ciphertext_len`

```c
uint32_t noxtls_mlkem_ciphertext_len(noxtls_mlkem_param_t param);
```

Returns the ciphertext length in bytes, or `0` for an unsupported parameter.

### `noxtls_mlkem_keygen`

```c
noxtls_return_t noxtls_mlkem_keygen(noxtls_mlkem_param_t param,
                                    uint8_t *public_key,
                                    uint8_t *secret_key);
```

Generates a key pair (FIPS 203 ML-KEM.KeyGen). The randomness comes from the DRBG.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | `NOXTLS_MLKEM_512`, `NOXTLS_MLKEM_768` or `NOXTLS_MLKEM_1024`. |
| `public_key` | out | Receives `noxtls_mlkem_public_key_len(param)` bytes. |
| `secret_key` | out | Receives `noxtls_mlkem_secret_key_len(param)` bytes. Wipe it when you no longer need it. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | Both keys were written. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| other | An error from the DRBG or the hash functions. The secret key buffer is zeroed. |

### `noxtls_mlkem_encaps`

```c
noxtls_return_t noxtls_mlkem_encaps(noxtls_mlkem_param_t param,
                                    const uint8_t *public_key,
                                    uint8_t *ciphertext,
                                    uint8_t *shared_secret_32);
```

Encapsulates to a public key (FIPS 203 ML-KEM.Encaps). The function runs the FIPS 203 modulus check on the key before it uses it.

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | Parameter set of `public_key`. |
| `public_key` | in | Peer public key, `noxtls_mlkem_public_key_len(param)` bytes. The function reads that many bytes. |
| `ciphertext` | out | Receives `noxtls_mlkem_ciphertext_len(param)` bytes. Send it to the peer. |
| `shared_secret_32` | out | Receives 32 bytes. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | Ciphertext and shared secret were written. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| `NOXTLS_RETURN_BAD_DATA` | The public key fails the modulus check. |
| other | An error from the DRBG or the hash functions. |

### `noxtls_mlkem_encaps_ex`

```c
noxtls_return_t noxtls_mlkem_encaps_ex(noxtls_mlkem_param_t param,
                                       const uint8_t *public_key,
                                       uint32_t public_key_len,
                                       uint8_t *ciphertext,
                                       uint8_t *shared_secret_32);
```

Length-checked encapsulation. Use it for a public key received from the network. It returns `NOXTLS_RETURN_BAD_DATA` when `public_key_len` is not `noxtls_mlkem_public_key_len(param)`, and otherwise behaves like `noxtls_mlkem_encaps`. A short key is rejected and never read past its end.

### `noxtls_mlkem_decaps`

```c
noxtls_return_t noxtls_mlkem_decaps(noxtls_mlkem_param_t param,
                                    const uint8_t *public_key,
                                    const uint8_t *secret_key,
                                    const uint8_t *ciphertext,
                                    uint8_t *shared_secret_32);
```

Recovers the shared secret from a ciphertext (FIPS 203 ML-KEM.Decaps).

| Parameter | Direction | Description |
| --- | --- | --- |
| `param` | in | Parameter set of the key pair. |
| `public_key` | in | Own public key. It must equal the copy stored inside `secret_key`. |
| `secret_key` | in | Own secret key, `noxtls_mlkem_secret_key_len(param)` bytes. |
| `ciphertext` | in | Peer ciphertext, `noxtls_mlkem_ciphertext_len(param)` bytes. The function reads that many bytes. |
| `shared_secret_32` | out | Receives 32 bytes. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | A shared secret was written. See the note below. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `param` is not a supported parameter set. |
| `NOXTLS_RETURN_FAILED` | `public_key` does not match the key inside `secret_key`. |
| `NOXTLS_RETURN_BAD_DATA` | The secret key fails the FIPS 203 hash check. |
| other | An error from the hash functions. |

Decapsulation uses implicit rejection in constant time. A ciphertext that does not re-encrypt correctly still returns `NOXTLS_RETURN_SUCCESS` and yields a pseudorandom secret that the sender does not know. The two sides then hold different keys, and the first authenticated message fails. A success code from this function does not authenticate the peer.

### `noxtls_mlkem_decaps_ex`

```c
noxtls_return_t noxtls_mlkem_decaps_ex(noxtls_mlkem_param_t param,
                                       const uint8_t *public_key,
                                       const uint8_t *secret_key,
                                       const uint8_t *ciphertext,
                                       uint32_t ciphertext_len,
                                       uint8_t *shared_secret_32);
```

Length-checked decapsulation. Use it for a ciphertext received from the network. It returns `NOXTLS_RETURN_BAD_DATA` when `ciphertext_len` is not `noxtls_mlkem_ciphertext_len(param)`, and otherwise behaves like `noxtls_mlkem_decaps`.

### `noxtls_mlkem_check_public_key`

```c
noxtls_return_t noxtls_mlkem_check_public_key(noxtls_mlkem_param_t param, const uint8_t *public_key);
```

Runs the FIPS 203 section 7.2 modulus check on a public key of `noxtls_mlkem_public_key_len(param)` bytes. Returns `NOXTLS_RETURN_SUCCESS` when the key is valid, `NOXTLS_RETURN_BAD_DATA` when it is not, `NOXTLS_RETURN_NULL` for a `NULL` key and `NOXTLS_RETURN_INVALID_PARAM` for an unsupported parameter. The encapsulation functions run this check themselves.

### `noxtls_mlkem_check_secret_key`

```c
noxtls_return_t noxtls_mlkem_check_secret_key(noxtls_mlkem_param_t param, const uint8_t *secret_key);
```

Runs the FIPS 203 section 7.3 hash check on a secret key of `noxtls_mlkem_secret_key_len(param)` bytes. The return codes match `noxtls_mlkem_check_public_key`. Use it to validate a key loaded from storage. The decapsulation functions run this check themselves.

### `noxtls_mlkem_keygen_derand`

```c
noxtls_return_t noxtls_mlkem_keygen_derand(noxtls_mlkem_param_t param,
                                           const uint8_t *d,
                                           const uint8_t *z,
                                           uint8_t *public_key,
                                           uint8_t *secret_key);
```

Deterministic key generation (FIPS 203 ML-KEM.KeyGen_internal) from the two 32-byte seeds `d` and `z`. Use it for known-answer tests, or to derive a key pair from a seed that you manage yourself. For a real key both seeds must be cryptographically random and secret. The return codes match `noxtls_mlkem_keygen`.

### `noxtls_mlkem_encaps_derand`

```c
noxtls_return_t noxtls_mlkem_encaps_derand(noxtls_mlkem_param_t param,
                                           const uint8_t *public_key,
                                           const uint8_t *m,
                                           uint8_t *ciphertext,
                                           uint8_t *shared_secret_32);
```

Deterministic encapsulation (FIPS 203 ML-KEM.Encaps_internal) with the 32-byte message `m`. It runs the public key modulus check. Use it for known-answer tests. The return codes match `noxtls_mlkem_encaps`.

### `noxtls_mlkem_set_test_random_sequence`

```c
void noxtls_mlkem_set_test_random_sequence(const uint8_t *bytes, uint32_t byte_len);
```

Test hook that replaces the DRBG output with a fixed byte sequence. It does nothing unless the library is built with `NOXTLS_ENABLE_TEST_HOOKS`. Do not call it in a product. Use the `_derand` functions for known-answer tests.

## Typical flow

1. Pick a parameter set. ML-KEM-768 is the common choice. CNSA 2.0 requires ML-KEM-1024.
2. Size your buffers with the `NOXTLS_MLKEM_MAX_*` macros or the length functions.
3. Receiver: call `noxtls_mlkem_keygen` and send the public key.
4. Sender: call `noxtls_mlkem_encaps_ex` and send the ciphertext.
5. Receiver: call `noxtls_mlkem_decaps_ex`.
6. Both: derive session keys from the shared secret with a KDF, then wipe the secret.

## Security notes

- A KEM gives confidentiality only. Authenticate the exchange with a signature, a certificate or a pre-shared key. TLS does this for you.
- Use the `_ex` functions for every key and ciphertext that crosses a trust boundary.
- Keep secret keys in protected storage and wipe RAM copies with `noxtls_secure_zero()`.
- In TLS, the standalone ML-KEM groups use the IANA named-group values. Some hybrid groups use private-use values. See [TLS 1.3 PQC](./tls13_pqc.md).

## See also

- [Post-quantum overview](../quantum-crypto.md)
- [HQC](./hqc.md)
- [CNSA 2.0 integration](../cnsa2-integration.md)
- [Return codes](./return_codes.md)

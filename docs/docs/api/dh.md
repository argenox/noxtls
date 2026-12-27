---
sidebar_position: 29
title: Diffie-Hellman (FFDHE)
description: "Finite-field Diffie-Hellman in NoxTLS: RFC 7919 FFDHE group parameters, ephemeral key generation, peer value validation and shared secret computation."
---

# Diffie-Hellman (FFDHE)

Finite-field Diffie-Hellman performs key agreement in the multiplicative group modulo a large prime. NoxTLS ships the RFC 7919 FFDHE groups (ffdhe2048, 3072, 4096, 6144 and 8192) and uses them for TLS `DHE` key exchange. Both peers generate an ephemeral key pair in the same group, exchange public values, and compute the same shared secret.

FFDHE is slower and has much larger public values than elliptic-curve key agreement at the same security level. Use it when a peer or a policy requires finite-field groups. Otherwise prefer [X25519](./x25519.md) or [ECDH](./ecc.md).

## Header and build flags

```c
#include "pkc/dh/noxtls_dh.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_DH` (default `ON`), defines `NOXTLS_FEATURE_DH` |
| Requires | `NOXTLS_CFG_FEATURE_PKC` and `NOXTLS_CFG_FEATURE_BIGNUM` |
| Library target | `noxtls_pkc` |
| Memory | Working buffers come from the library allocator. Keys and secrets are caller-allocated. |
| Random source | A DRBG seeded from the library entropy source. See [RNG and entropy](../guides/entropy.md). |

## Types and constants

There are no DH-specific types. All values are big-endian byte arrays of `p_len` bytes, where `p_len` is the group size.

| TLS named group | Value | `p_len` in bytes |
|---|---|---|
| `TLS_NAMED_GROUP_FFDHE2048` | 256 | 256 |
| `TLS_NAMED_GROUP_FFDHE3072` | 257 | 384 |
| `TLS_NAMED_GROUP_FFDHE4096` | 258 | 512 |
| `TLS_NAMED_GROUP_FFDHE6144` | 259 | 768 |
| `TLS_NAMED_GROUP_FFDHE8192` | 260 | 1024 |

The group constants are defined in `tls/noxtls_tls_common.h`. The generator is 2 for every group.

## Example

The program below compiles against the 0.4.0 headers and runs as shown. Two parties agree on a secret in ffdhe2048.

```c
/* FFDHE-2048 (RFC 7919) key agreement between two parties. */
#include <stdio.h>
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_memory.h"
#include "pkc/dh/noxtls_dh.h"

#define FFDHE2048_GROUP 256U /* TLS NamedGroup ffdhe2048 (TLS_NAMED_GROUP_FFDHE2048) */
#define FFDHE2048_BYTES 256U

int main(void)
{
    const uint8_t *p = NULL;
    const uint8_t *g = NULL;
    uint32_t p_len = 0U;
    static uint8_t a_priv[FFDHE2048_BYTES], a_pub[FFDHE2048_BYTES], a_secret[FFDHE2048_BYTES];
    static uint8_t b_priv[FFDHE2048_BYTES], b_pub[FFDHE2048_BYTES], b_secret[FFDHE2048_BYTES];
    int ok = 0;

    /* p and g point at read-only library data. */
    if ((noxtls_dh_ffdhe_params(FFDHE2048_GROUP, &p, &g, &p_len) != NOXTLS_RETURN_SUCCESS) ||
        (p_len != FFDHE2048_BYTES)) {
        return 1;
    }

    if ((noxtls_dh_ffdhe_generate_ephemeral(FFDHE2048_GROUP, a_priv, a_pub) == NOXTLS_RETURN_SUCCESS) &&
        (noxtls_dh_ffdhe_generate_ephemeral(FFDHE2048_GROUP, b_priv, b_pub) == NOXTLS_RETURN_SUCCESS) &&
        /* Always validate the peer value before using it. */
        (noxtls_dh_ffdhe_validate_client_key_share(FFDHE2048_GROUP, b_pub, p_len) == NOXTLS_RETURN_SUCCESS) &&
        (noxtls_dh_ffdhe_validate_client_key_share(FFDHE2048_GROUP, a_pub, p_len) == NOXTLS_RETURN_SUCCESS) &&
        (noxtls_dh_shared_secret(a_priv, p_len, b_pub, p_len, p, p_len, a_secret) == NOXTLS_RETURN_SUCCESS) &&
        (noxtls_dh_shared_secret(b_priv, p_len, a_pub, p_len, p, p_len, b_secret) == NOXTLS_RETURN_SUCCESS) &&
        (memcmp(a_secret, b_secret, p_len) == 0)) {
        printf("FFDHE-2048 shared secrets match (%u bytes)\n", (unsigned)p_len);
        ok = 1;
    }

    noxtls_secure_zero(a_priv, sizeof(a_priv));
    noxtls_secure_zero(b_priv, sizeof(b_priv));
    noxtls_secure_zero(a_secret, sizeof(a_secret));
    noxtls_secure_zero(b_secret, sizeof(b_secret));
    return (ok != 0) ? 0 : 1;
}
```

## Functions

### `noxtls_dh_ffdhe_params`

```c
noxtls_return_t noxtls_dh_ffdhe_params(uint16_t named_group,
                                       const uint8_t * *p,
                                       const uint8_t * *g,
                                       uint32_t *p_len);
```

Look up the RFC 7919 FFDHE group parameters (p, g) for a TLS named group.

**Parameters:**

- `named_group` (in): TLS NamedGroup: `TLS_NAMED_GROUP_FFDHE2048`, `TLS_NAMED_GROUP_FFDHE3072`, `TLS_NAMED_GROUP_FFDHE4096`, `TLS_NAMED_GROUP_FFDHE6144` or `TLS_NAMED_GROUP_FFDHE8192` (256 to 260, see `noxtls_tls_common`.h).
- `p` (out): Receives a pointer to the prime modulus, `*p_len` bytes, big-endian. Points at read-only library data: do not write through it or free it.
- `g` (out): Receives a pointer to the generator (value 2), `*p_len` bytes, big-endian, zero-padded on the left. Read-only library data.
- `p_len` (out): Receives the length of p and g in bytes (256, 384, 512, 768 or 1024).

**Returns:** `NOXTLS_RETURN_SUCCESS` if the group is supported. `NOXTLS_RETURN_NULL` if an output pointer is NULL. `NOXTLS_RETURN_FAILED` for an unknown group.

### `noxtls_dh_ffdhe_generate_ephemeral`

```c
noxtls_return_t noxtls_dh_ffdhe_generate_ephemeral(uint16_t named_group,
                                                   uint8_t *private_out,
                                                   uint8_t *public_out);
```

Generate an ephemeral key pair for an RFC 7919 FFDHE group using a short private exponent.

Uses the minimum private exponent length from RFC 7919 for safe-prime groups, which matches common TLS stacks and keeps large-group handshakes practical. The exponent comes from a DRBG seeded by the library entropy source.

**Parameters:**

- `named_group` (in): TLS NamedGroup (`TLS_NAMED_GROUP_FFDHE2048` to `TLS_NAMED_GROUP_FFDHE8192`).
- `private_out` (out): Receives the private exponent, p_len bytes, big-endian, high bytes zero. Caller-allocated: size it from `noxtls_dh_ffdhe_params()`. Secret: wipe after use.
- `public_out` (out): Receives the public value g^x mod p, p_len bytes, big-endian. Caller-allocated.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if an output pointer is NULL. `NOXTLS_RETURN_FAILED` for an unknown group or a DRBG or arithmetic failure. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` if a working buffer cannot be allocated. On failure both outputs are wiped.

### `noxtls_dh_ffdhe_validate_client_key_share`

```c
noxtls_return_t noxtls_dh_ffdhe_validate_client_key_share(uint16_t named_group,
                                                          const uint8_t *key_exchange,
                                                          uint32_t key_exchange_len);
```

Validate a peer FFDHE public value for a named group before using it.

Checks the length and that the value lies in the valid range for the group, so degenerate values such as 0, 1 and p - 1 are rejected.

**Parameters:**

- `named_group` (in): TLS NamedGroup (`TLS_NAMED_GROUP_FFDHE2048` to `TLS_NAMED_GROUP_FFDHE8192`).
- `key_exchange` (in): Peer public value, big-endian.
- `key_exchange_len` (in): Length of key_exchange in bytes. Must equal the group size p_len.

**Returns:** `NOXTLS_RETURN_SUCCESS` if the value is acceptable. `NOXTLS_RETURN_NULL` if key_exchange is NULL with a non-zero length. `NOXTLS_RETURN_FAILED` for an unknown group, a wrong length or an out-of-range value. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` if a working buffer cannot be allocated.

### `noxtls_dh_generate_key`

```c
noxtls_return_t noxtls_dh_generate_key(const uint8_t *p,
                                       uint32_t p_len,
                                       const uint8_t *g,
                                       uint32_t g_len,
                                       uint8_t *private_out,
                                       uint8_t *public_out);
```

Generate an ephemeral Diffie-Hellman key pair for caller-supplied group parameters.

The private exponent is drawn from [2, p-2] by bounded rejection sampling over bitlen(p) bits, and public = g^private mod p. Fails for even p, p below 5, or g outside [2, p-2]. The function does not check that p is prime or a safe prime: use only trusted parameters, preferably the RFC 7919 groups from `noxtls_dh_ffdhe_params()`.

**Parameters:**

- `p` (in): Prime modulus, big-endian.
- `p_len` (in): Length of p in bytes.
- `g` (in): Generator, big-endian (typically 2).
- `g_len` (in): Length of g in bytes. May exceed p_len only if the extra leading bytes are zero.
- `private_out` (out): Receives the private exponent, p_len bytes, big-endian. Caller-allocated. Secret: wipe after use.
- `public_out` (out): Receives g^private mod p, p_len bytes, big-endian. Caller-allocated.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_FAILED` for zero lengths, rejected parameters, or a DRBG or arithmetic failure. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` if a working buffer cannot be allocated.

### `noxtls_dh_shared_secret`

```c
noxtls_return_t noxtls_dh_shared_secret(const uint8_t *private_key,
                                        uint32_t private_len,
                                        const uint8_t *peer_public,
                                        uint32_t peer_len,
                                        const uint8_t *p,
                                        uint32_t p_len,
                                        uint8_t *secret_out);
```

Compute the Diffie-Hellman shared secret Z = peer_public^private mod p.

The peer value is range-checked before the exponentiation. The result keeps its leading zero bytes (fixed p_len length), which is the form TLS 1.3 expects; TLS 1.2 strips them.

**Parameters:**

- `private_key` (in): Local private exponent, big-endian.
- `private_len` (in): Length of private_key in bytes (normally p_len). Must not be 0.
- `peer_public` (in): Peer public value, big-endian.
- `peer_len` (in): Length of peer_public in bytes. If greater than p_len the extra leading bytes must be zero (the low p_len bytes are used), otherwise the value is rejected.
- `p` (in): Prime modulus, big-endian.
- `p_len` (in): Length of p in bytes.
- `secret_out` (out): Receives the shared secret, p_len bytes, big-endian. Caller-allocated, at least p_len bytes. Secret: wipe after use.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_FAILED` for zero lengths, an out-of-range peer value or an arithmetic failure. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` if a working buffer cannot be allocated.

## Security notes

- Use the RFC 7919 groups. `noxtls_dh_generate_key()` accepts custom parameters but cannot check that they form a safe group. Parameters from an untrusted source can be chosen to leak the private exponent.
- Validate the peer public value before use. `noxtls_dh_shared_secret()` range-checks it, and `noxtls_dh_ffdhe_validate_client_key_share()` does the same check for a named group before any other work.
- Generate a fresh key pair per session for forward secrecy.
- The shared secret keeps its leading zero bytes. TLS 1.3 uses it in that form. TLS 1.2 strips leading zeros before the PRF.
- Pass the shared secret through [HKDF](./kdf.md) or the protocol key schedule. Wipe private exponents and secrets after use.

## See also

- [X25519](./x25519.md) and [ECC, ECDH and ECDSA](./ecc.md)
- [Key derivation](./kdf.md)
- [Return codes](./return_codes.md)

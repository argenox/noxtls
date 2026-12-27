---
sidebar_position: 28
title: DSA
description: "DSA (FIPS 186-4) in NoxTLS: domain parameter and key management, key generation, signing and verification for moduli up to 3072 bits."
---

# DSA

DSA is the finite-field Digital Signature Algorithm of FIPS 186-4. A key consists of domain parameters (p, q, g), a public key y and a private key x. Signatures are a pair (r, s) of `q_len` bytes each.

DSA is a legacy algorithm: FIPS 186-5 no longer approves it for generating new signatures. NoxTLS provides it for interoperability with existing systems and for verifying existing signatures. For new designs use [ECDSA](./ecc.md) or [Ed25519](./ed25519.md).

## Header and build flags

```c
#include "pkc/dsa/noxtls_dsa.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_DSA` (default `ON`), defines `NOXTLS_FEATURE_DSA` |
| Requires | `NOXTLS_CFG_FEATURE_PKC`, `NOXTLS_CFG_FEATURE_BIGNUM` and the hash you sign with |
| Library target | `noxtls_pkc` |
| Memory | Key buffers and working buffers come from the library allocator |
| Random source | A DRBG seeded from the library entropy source, for key generation and for the per-signature nonce. See [RNG and entropy](../guides/entropy.md). |

## Types and constants

| Name | Value | Meaning |
|---|---|---|
| `DSA_MAX_P_BYTES` | 384 | Longest p, g and y in bytes (3072-bit p) |
| `DSA_MAX_Q_BYTES` | 32 | Longest q, x, r and s in bytes (256-bit q) |

### `dsa_key_t`

| Field | Size in bytes | Meaning |
|---|---|---|
| `p_len`, `q_len` | | Lengths of p and q in bytes |
| `p`, `g` | `p_len` | Prime modulus and generator |
| `q` | `q_len` | Prime order of the subgroup, a divisor of p - 1 |
| `y` | `p_len` | Public key, g^x mod p |
| `x` | `q_len` | Private key in [1, q-1]. Leave it zero in a verification-only key. |

All values are big-endian. The buffers are allocated by `noxtls_dsa_key_init()` and released by `noxtls_dsa_key_free()`.

### `dsa_signature_t`

Holds `r` and `s` in fixed arrays of `DSA_MAX_Q_BYTES` bytes plus `q_len`, the number of bytes in use. It contains no heap memory.

## Example

The program below compiles against the 0.4.0 headers and runs as shown. It loads 2048/256-bit domain parameters, generates a key pair, signs and verifies.

```c
/* DSA (FIPS 186-4): load 2048/256 domain parameters, generate a key, sign and verify. */
#include <stdio.h>
#include "noxtls_common.h"
#include "pkc/dsa/noxtls_dsa.h"

/* Example domain parameters (L = 2048, N = 256), generated for this page. Generate your own,
 * for example with "openssl dsaparam 2048", and distribute them with the public key. */
static const char P_HEX[] =
    "88715534CAD6D7FFF4052EC9CB97F2F8A3E6CE47D9DB20232355A27FBFB3D9B8"
    "70572F9AD4FFE6ACE40E3DBB3AB15F211D5F392823A0F625940DE2E31B0CCB5C"
    "E0CF0D1FB8D039A505FCBF40042C69C992F5DD7081D6A001C621DB85D2653054"
    "E36572F8C7363447DA45F1E9712D06443262619AC6AC08C54BA847E0D00715CF"
    "93AE93BE15E887DF6B1A1FE242E6255433FED4A883E904619D5BDD96CDC12741"
    "4EA196213D92085A63905285089F780B66644A95CBDECBC44A132433DB38BFDF"
    "AFDA62E8B72A405BB365361FA5383B1269D575634D0F6EF27D8D14F461C30E06"
    "24FC5C8199B4534F0E3E3873541FAB6DE78FE3D304E2C94F0F1FE0E1FE4CB50B";
static const char Q_HEX[] =
    "E320908AB48A556FF91CF7F6D0B9D758F8E4EE12E8C87D15CC2B70ACF9B2D6FB";
static const char G_HEX[] =
    "6EB0A2D540A6D4BC2C97BC35707BD96488ADF7FDF7B9B6F53DB9CBE4169BBDD3"
    "1C9A0885026495D857A9F35916A8C527DC7D3940B6D635937739BDE3987E0F2D"
    "8F8B4F3AB8D085AA630BFF07BBBFFA9C22AF7511A7F50152CE5F2DA3ECBF39C7"
    "CE2D0E7AE474C238B58215DD7755D9E291E9F09B9F88AF0A164123BC6EC6DE5E"
    "3BDC246BFFE78A0A3024E0E4C76AF2AAD3CC7F8A620D31D822E8DA855DF456EC"
    "DEA5CB9B2758366AC4FD20B55797FE381C11B9E5038F43ECA6F4974D882DC1C9"
    "F11BF478148A9543B81D24331AD4EA1147A043E2BE6ACECB2183FAF118BEE7CD"
    "9B08835C59094E0051D36E16A1C536C810E03955A4C8809C1B1F6C86F2A1E5B2";

static uint32_t hex_to_bytes(const char *hex, uint8_t *out, uint32_t out_cap)
{
    uint32_t n = 0U;
    while ((hex[0] != '\0') && (hex[1] != '\0') && (n < out_cap)) {
        unsigned int byte = 0U;
        if (sscanf(hex, "%2x", &byte) != 1) {
            return 0U;
        }
        out[n] = (uint8_t)byte;
        n++;
        hex += 2;
    }
    return n;
}

int main(void)
{
    static const uint8_t msg[] = "release 4.2.0";
    static uint8_t p[DSA_MAX_P_BYTES], g[DSA_MAX_P_BYTES];
    uint8_t q[DSA_MAX_Q_BYTES];
    dsa_key_t key;
    dsa_signature_t sig;
    int ok = 0;

    const uint32_t p_len = hex_to_bytes(P_HEX, p, sizeof(p));
    const uint32_t q_len = hex_to_bytes(Q_HEX, q, sizeof(q));
    const uint32_t g_len = hex_to_bytes(G_HEX, g, sizeof(g));

    /* key_init copies p, q and g. key_generate then fills x and y. */
    if (noxtls_dsa_key_init(&key, p, p_len, q, q_len, g, g_len) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    (void)noxtls_dsa_signature_init(&sig, q_len);
    if ((noxtls_dsa_key_generate(&key) == NOXTLS_RETURN_SUCCESS) &&
        (noxtls_dsa_sign(&key, msg, (uint32_t)sizeof(msg) - 1U, &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS) &&
        (noxtls_dsa_verify(&key, msg, (uint32_t)sizeof(msg) - 1U, &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS)) {
        printf("DSA signature verified (r and s are %u bytes each)\n", (unsigned)sig.q_len);
        ok = 1;
    }

    (void)noxtls_dsa_signature_free(&sig);
    (void)noxtls_dsa_key_free(&key);
    return (ok != 0) ? 0 : 1;
}
```

## Key management

### `noxtls_dsa_key_init`

```c
noxtls_return_t noxtls_dsa_key_init(dsa_key_t *key,
                                    const uint8_t *p,
                                    uint32_t p_len,
                                    const uint8_t *q,
                                    uint32_t q_len,
                                    const uint8_t *g,
                                    uint32_t g_len);
```

Allocate a DSA key and copy in the domain parameters p, q and g.

Allocates p, g and y (p_len bytes each) and q and x (q_len bytes each). y and x are zeroed: set them with `noxtls_dsa_key_set_public()` and `noxtls_dsa_key_set_private()`, or call `noxtls_dsa_key_generate()`. The parameters are not checked for primality.

**Parameters:**

- `key` (out): Key structure to initialize. Caller-allocated. Release with `noxtls_dsa_key_free()`.
- `p` (in): Prime modulus, big-endian. Copied.
- `p_len` (in): Length of p in bytes, 1 to `DSA_MAX_P_BYTES` (384).
- `q` (in): Prime order of the subgroup, big-endian. Copied.
- `q_len` (in): Length of q in bytes, 1 to `DSA_MAX_Q_BYTES` (32).
- `g` (in): Generator, big-endian. Copied.
- `g_len` (in): Length of g in bytes. Must equal p_len (left-pad with zeros).

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_FAILED` for a length outside the limits or g_len different from p_len. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` if an allocation fails (the key is freed again).

### `noxtls_dsa_key_set_public`

```c
noxtls_return_t noxtls_dsa_key_set_public(dsa_key_t *key, const uint8_t *y);
```

Copy a public key value y into an initialized DSA key.

**Parameters:**

- `key` (in, out): Key initialized with `noxtls_dsa_key_init()`.
- `y` (in): Public key y = g^x mod p, exactly `key->p_len` bytes, big-endian. Copied.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if a pointer is NULL or the key is not initialized.

### `noxtls_dsa_key_set_private`

```c
noxtls_return_t noxtls_dsa_key_set_private(dsa_key_t *key, const uint8_t *x);
```

Copy a private key value x into an initialized DSA key.

**Parameters:**

- `key` (in, out): Key initialized with `noxtls_dsa_key_init()`.
- `x` (in): Private key in [1, q-1], exactly `key->q_len` bytes, big-endian. Copied.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if a pointer is NULL or the key is not initialized.

### `noxtls_dsa_key_generate`

```c
noxtls_return_t noxtls_dsa_key_generate(dsa_key_t *key);
```

Generate a DSA key pair (x, y) for the domain parameters already stored in the key.

Draws x from a DRBG seeded by the library entropy source, reduces it into [1, q-1] and computes y = g^x mod p.

**Parameters:**

- `key` (in, out): Key initialized with `noxtls_dsa_key_init()`. Receives x and y.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if key is NULL or not initialized. `NOXTLS_RETURN_FAILED` or another error code if allocation, the DRBG or the arithmetic fails. On failure x and y are wiped.

### `noxtls_dsa_key_free`

```c
noxtls_return_t noxtls_dsa_key_free(dsa_key_t *key);
```

Wipe the private key and free all buffers of a DSA key.

**Parameters:**

- `key` (in, out): Key initialized with `noxtls_dsa_key_init()`. Buffer pointers are set to NULL and the lengths to 0. The structure itself is not freed.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if key is NULL.

## Signing and verification

### `noxtls_dsa_sign`

```c
noxtls_return_t noxtls_dsa_sign(const dsa_key_t *key,
                                const uint8_t *noxtls_message,
                                uint32_t message_len,
                                dsa_signature_t *signature,
                                noxtls_hash_algos_t hash_algo);
```

Sign a message with DSA (FIPS 186-4): the message is hashed, then signed.

The per-signature nonce k is random (drawn with extra bits and reduced modulo q - 1, then offset into [1, q-1]). Secret-dependent reductions and the inversion of k use constant-time routines.

**Parameters:**

- `key` (in): Key with domain parameters and private key x.
- `noxtls_message` (in): Message bytes. Must not be NULL.
- `message_len` (in): Message length in bytes.
- `signature` (out): Receives r and s (q_len bytes each, big-endian) and q_len. Caller-allocated.
- `hash_algo` (in): Digest: `NOXTLS_HASH_SHA1`, `NOXTLS_HASH_SHA_224`, `NOXTLS_HASH_SHA_256`, `NOXTLS_HASH_SHA_384` or `NOXTLS_HASH_SHA_512`. The leftmost q_len bytes of the digest are used.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers or a key without a private part. `NOXTLS_RETURN_INVALID_ALGORITHM` for an unknown hash_algo. `NOXTLS_RETURN_NOT_SUPPORTED` for a digest compiled out. `NOXTLS_RETURN_FAILED` or `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` for invalid key lengths, an even q, or an allocation, DRBG or arithmetic failure.

### `noxtls_dsa_verify`

```c
noxtls_return_t noxtls_dsa_verify(const dsa_key_t *key,
                                  const uint8_t *noxtls_message,
                                  uint32_t message_len,
                                  const dsa_signature_t *signature,
                                  noxtls_hash_algos_t hash_algo);
```

Verify a DSA signature over a message.

Domain parameters and the public key are sanity-checked (odd p and q, g and y in (1, p)) and r and s must lie in [1, q-1] before any exponentiation.

**Parameters:**

- `key` (in): Key with domain parameters and public key y. The private part is not used.
- `noxtls_message` (in): Message bytes. Must not be NULL.
- `message_len` (in): Message length in bytes.
- `signature` (in): Signature. `signature->q_len` must equal `key->q_len`.
- `hash_algo` (in): Digest used by the signer (same set as `noxtls_dsa_sign()`).

**Returns:** `NOXTLS_RETURN_SUCCESS` if the signature is valid. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_FAILED` for inconsistent lengths, rejected parameters or a signature that does not verify. Treat every value other than `NOXTLS_RETURN_SUCCESS` as an invalid signature.

### `noxtls_dsa_signature_init`

```c
noxtls_return_t noxtls_dsa_signature_init(dsa_signature_t *sig, uint32_t q_len);
```

Clear a DSA signature structure and set its component length.

**Parameters:**

- `sig` (out): Signature structure. Caller-allocated. Holds no heap memory.
- `q_len` (in): Length of r and s in bytes, at most `DSA_MAX_Q_BYTES`.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if sig is NULL or q_len exceeds `DSA_MAX_Q_BYTES`.

### `noxtls_dsa_signature_free`

```c
noxtls_return_t noxtls_dsa_signature_free(dsa_signature_t *sig);
```

Clear a DSA signature structure.

**Parameters:**

- `sig` (in, out): Signature structure. r, s and q_len are zeroed. Nothing is freed.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if sig is NULL.

## Security notes

- The domain parameters are not checked for primality. Take them from a trusted source. Parameters chosen by an attacker can make signatures forgeable.
- The nonce k is random for every signature. A repeated or biased nonce reveals the private key, so the entropy source must be sound.
- Use (2048, 256) or (3072, 256) parameter sizes with SHA-256 or stronger. (1024, 160) with SHA-1 is for verifying legacy signatures only.
- `noxtls_dsa_verify()` rejects r and s outside [1, q-1] and inconsistent domain parameters before doing any exponentiation.
- `noxtls_dsa_key_free()` wipes the private key before freeing it.

## See also

- [ECC, ECDH and ECDSA](./ecc.md)
- [Common hash API](./hash.md) for `noxtls_hash_algos_t`
- [Return codes](./return_codes.md)

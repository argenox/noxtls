---
sidebar_position: 27
title: RSA
description: "RSA in NoxTLS: key generation, public-only keys, PKCS#1 v1.5 encryption and signatures, RSASSA-PSS, and platform big-integer hooks."
---

# RSA

The RSA module provides key generation, RSAES-PKCS1-v1_5 encryption and decryption, RSASSA-PKCS1-v1_5 signatures and RSASSA-PSS signatures (RFC 8017) for 1024 to 4096-bit keys. TLS uses it for RSA certificates: PSS for TLS 1.3 CertificateVerify, and PKCS#1 v1.5 or PSS for TLS 1.2.

RSA keys and signatures are large and private-key operations are slow compared with elliptic curves. Use RSA when you must interoperate with an existing RSA PKI. For new designs on constrained devices prefer [ECDSA](./ecc.md) or [Ed25519](./ed25519.md).

## Header and build flags

```c
#include "pkc/rsa/noxtls_rsa.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_RSA` (default `ON`), defines `NOXTLS_FEATURE_RSA` |
| Requires | `NOXTLS_CFG_FEATURE_PKC`, `NOXTLS_CFG_FEATURE_BIGNUM` and the hash you sign with |
| Library target | `noxtls_pkc` |
| Memory | Key components and working buffers come from the library allocator (`NOXTLS_CALLOC`) |
| Random source | Key generation, encryption padding, PSS salts and blinding draw from the PKC DRBG. See [RNG and entropy](../guides/entropy.md). |

## Types and constants

| Name | Value | Meaning |
|---|---|---|
| `RSA_MIN_KEY_SIZE`, `RSA_MAX_KEY_SIZE` | 1024, 4096 | Accepted modulus sizes in bits. The size must be a multiple of 16. |
| `rsa_key_size_t` | `uint32_t` | Modulus size in bits |
| `RSA_1024_BIT`, `RSA_2048_BIT`, `RSA_3072_BIT`, `RSA_4096_BIT` | 1024 to 4096 | Common `rsa_key_size_t` values |
| `NOXTLS_RSA_MAX_PUBEXP_BYTES` | 8 | Largest accepted public exponent in significant bytes. Override at build time only if you must accept larger exponents. |

### `rsa_key_t`

All components are big-endian byte arrays owned by the key and released by `noxtls_rsa_key_free()`.

| Field | Size in bytes | Meaning |
|---|---|---|
| `n` | `key_bytes` | Modulus |
| `e` | `e_len` | Public exponent. `e_len` is `key_bytes` after `noxtls_rsa_key_init()` and the stripped length after `noxtls_rsa_key_init_public()`. |
| `d` | `key_bytes` | Private exponent. NULL in a public-only key. |
| `p`, `q` | `key_bytes / 2` | Primes, used for CRT. NULL in a public-only key. |
| `dp`, `dq`, `qi` | `key_bytes / 2` | CRT exponents and coefficient |
| `key_size`, `key_bytes` | | Modulus size in bits and in bytes |

A full RSA-2048 key holds 1408 bytes of component buffers. A public-only key holds 259. To load a key from PEM or DER use the X.509 private key functions on the [Certificates](./certs.md) page.

## Example

The program below compiles against the 0.4.0 headers and runs as shown. It generates a 2048-bit key (a few seconds on a desktop machine, much longer on a microcontroller), signs with PSS, verifies with a public-only key, and encrypts and decrypts a 16-byte secret.

```c
/* RSA-2048: generate a key, sign with RSASSA-PSS, verify with a public-only key,
 * then encrypt and decrypt a short secret with PKCS#1 v1.5. */
#include <stdio.h>
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_memory.h"
#include "pkc/rsa/noxtls_rsa.h"

int main(void)
{
    static const uint8_t msg[] = "config bundle 12";
    static const uint8_t secret[16] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F };
    static uint8_t sig[RSA_2048_BIT / 8U];
    static uint8_t ct[RSA_2048_BIT / 8U];
    uint8_t pt[RSA_2048_BIT / 8U];
    uint32_t sig_len = sizeof(sig);
    uint32_t ct_len = sizeof(ct);
    uint32_t pt_len = sizeof(pt);
    rsa_key_t key;
    rsa_key_t pub;
    int ok = 0;

    /* key_generate initializes the key itself. Free it on every path. */
    if (noxtls_rsa_key_generate(&key, RSA_2048_BIT) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_rsa_key_free(&key);
        return 1;
    }

    /* A verifier only needs n and e: build the small public-only key from them. */
    if (noxtls_rsa_key_init_public(&pub, RSA_2048_BIT, key.n, key.key_bytes, key.e, key.e_len) == NOXTLS_RETURN_SUCCESS) {
        if ((noxtls_rsa_sign_pss(&key, msg, (uint32_t)sizeof(msg) - 1U, sig, &sig_len, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS) &&
            (noxtls_rsa_verify_pss(&pub, msg, (uint32_t)sizeof(msg) - 1U, sig, sig_len, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS)) {
            printf("RSA-PSS signature verified (%u bytes)\n", (unsigned)sig_len);

            if ((noxtls_rsa_encrypt(&pub, secret, (uint32_t)sizeof(secret), ct, &ct_len) == NOXTLS_RETURN_SUCCESS) &&
                (noxtls_rsa_decrypt(&key, ct, ct_len, pt, &pt_len) == NOXTLS_RETURN_SUCCESS) &&
                (pt_len == sizeof(secret)) && (memcmp(pt, secret, sizeof(secret)) == 0)) {
                printf("RSA decryption recovered the %u-byte secret\n", (unsigned)pt_len);
                ok = 1;
            }
        }
        (void)noxtls_rsa_key_free(&pub);
    }

    noxtls_secure_zero(pt, sizeof(pt));
    (void)noxtls_rsa_key_free(&key);
    return (ok != 0) ? 0 : 1;
}
```

## Key management

### `noxtls_rsa_key_init`

```c
noxtls_return_t noxtls_rsa_key_init(rsa_key_t *key, rsa_key_size_t key_size);
```

Allocate a full (private) RSA key with all components zeroed and e set to 65537.

Allocates n, e and d (key_bytes each) and p, q, dp, dq and qi (key_bytes / 2 each) from the library allocator. The caller then fills the components (big-endian, left-padded to the buffer size), or calls `noxtls_rsa_key_generate()` instead, which performs this initialization itself. Any previous content of key is overwritten without being freed.

**Parameters:**

- `key` (out): Key structure to initialize. Caller-allocated. Release with `noxtls_rsa_key_free()`.
- `key_size` (in): Modulus size in bits: `RSA_MIN_KEY_SIZE` (1024) to `RSA_MAX_KEY_SIZE` (4096), a multiple of 16. Use the `RSA_1024_BIT`, `RSA_2048_BIT`, `RSA_3072_BIT` or `RSA_4096_BIT` constants.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if key is NULL. `NOXTLS_RETURN_FAILED` for an unsupported key_size. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` if an allocation fails (the key is freed again).

### `noxtls_rsa_key_init_public`

```c
noxtls_return_t noxtls_rsa_key_init_public(rsa_key_t *key,
                                           rsa_key_size_t key_size,
                                           const uint8_t *n,
                                           uint32_t n_len,
                                           const uint8_t *e,
                                           uint32_t e_len);
```

Build a public-only RSA key from a modulus and public exponent.

For verify, verify_pss and encrypt. Allocates only n (key_bytes) and e (e_len bytes after stripping leading zeros) and copies both in; d, p, q, dp, dq and qi stay NULL. Private-key operations on such a key fail with `NOXTLS_RETURN_INVALID_PARAM`. RSA-2048 needs 256 + 3 bytes of key buffers instead of 1408 (RSA-4096: 515 instead of 2816).

The key is validated before anything is allocated: n must be odd, and e must be odd, at least 3 and at most `NOXTLS_RSA_MAX_PUBEXP_BYTES` significant bytes. The same checks run before every public-key operation, so an untrusted key (for example from a peer's certificate chain) can never cost more than a short-exponent exponentiation.

**Parameters:**

- `key` (out): Key structure to initialize. Caller-allocated. Release with `noxtls_rsa_key_free()`.
- `key_size` (in): Modulus size in bits (same rules as `noxtls_rsa_key_init()`).
- `n` (in): Modulus, big-endian. Leading zero bytes (DER INTEGER padding) are allowed. Copied.
- `n_len` (in): Length of n in bytes. The significant length must not exceed key_size / 8.
- `e` (in): Public exponent, big-endian. Copied.
- `e_len` (in): Length of e in bytes.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_FAILED` for an unsupported key_size. `NOXTLS_RETURN_INVALID_PARAM` for an empty, zero, oversized or even n, or an e that is even, below 3 or longer than `NOXTLS_RSA_MAX_PUBEXP_BYTES`. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` if an allocation fails.

### `noxtls_rsa_key_generate`

```c
noxtls_return_t noxtls_rsa_key_generate(rsa_key_t *key, rsa_key_size_t key_size);
```

Generate an RSA key pair with public exponent 65537.

Calls `noxtls_rsa_key_init()` itself, so key must not already hold allocated components. The top two bits of each prime are set, so the modulus always has exactly key_size bits, and p and q are checked to differ. Randomness comes from the PKC DRBG (`noxtls_pkc_rng_generate()`), so an entropy source must be available. Generation time grows steeply with key_size and uses the heap for working buffers.

**Parameters:**

- `key` (out): Key structure to fill. Caller-allocated. Release with `noxtls_rsa_key_free()`, also after a failure.
- `key_size` (in): Modulus size in bits (same rules as `noxtls_rsa_key_init()`).

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if key is NULL. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` if key allocation fails. `NOXTLS_RETURN_FAILED` for an unsupported key_size, a DRBG failure, a working-buffer allocation failure or failure to find primes. On failure the key components are wiped.

### `noxtls_rsa_key_free`

```c
noxtls_return_t noxtls_rsa_key_free(rsa_key_t *key);
```

Wipe and free every component of an RSA key.

**Parameters:**

- `key` (in, out): Key initialized by `noxtls_rsa_key_init()`, `noxtls_rsa_key_init_public()` or `noxtls_rsa_key_generate()`. Component pointers are set to NULL. The structure itself is not freed. Safe to call on a partly initialized key.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if key is NULL.

## Encryption and decryption

### `noxtls_rsa_encrypt`

```c
noxtls_return_t noxtls_rsa_encrypt(const rsa_key_t *key,
                                   const uint8_t *plaintext,
                                   uint32_t plaintext_len,
                                   uint8_t *ciphertext,
                                   uint32_t *ciphertext_len);
```

Encrypt with RSAES-PKCS1-v1_5 (RFC 8017) using the public key.

**Parameters:**

- `key` (in): Public or full key. Validated before use (odd n, bounded odd e).
- `plaintext` (in): Message to encrypt.
- `plaintext_len` (in): Message length in bytes, at most key_bytes - 11.
- `ciphertext` (out): Receives key_bytes bytes. Caller-allocated.
- `ciphertext_len` (in, out): In: capacity of ciphertext in bytes, at least key_bytes. Out: bytes written (key_bytes).

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers or a key without n or e. `NOXTLS_RETURN_INVALID_PARAM` for a public key that fails validation. `NOXTLS_RETURN_FAILED` if the message is too long, the output buffer is too small, random padding cannot be generated or an allocation fails.

### `noxtls_rsa_decrypt`

```c
noxtls_return_t noxtls_rsa_decrypt(const rsa_key_t *key,
                                   const uint8_t *ciphertext,
                                   uint32_t ciphertext_len,
                                   uint8_t *plaintext,
                                   uint32_t *plaintext_len);
```

Decrypt RSAES-PKCS1-v1_5 ciphertext with the private key.

The private-key operation is blinded and fault-checked, and unpadding is constant time. Once the private-key operation has run, min(`*plaintext_len`, key_bytes - 11) bytes of plaintext are always written (the message followed by zeros, or zeros when the padding is invalid or the message does not fit), so the work done does not depend on padding validity. The return code itself reveals validity: protocol code must not branch on it in a way an attacker can observe (TLS: RFC 5246 section 7.4.7.1).

**Parameters:**

- `key` (in): Full private key (d required; CRT components used when present).
- `ciphertext` (in): Ciphertext, big-endian, numerically below n.
- `ciphertext_len` (in): Must equal key_bytes.
- `plaintext` (out): Receives the message. Caller-allocated.
- `plaintext_len` (in, out): In: capacity of plaintext in bytes. Out: message length on success, 0 on failure.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` for a public-only or incomplete key. `NOXTLS_RETURN_FAILED` for a wrong ciphertext length, a ciphertext not below n, invalid padding, a message that does not fit, or an allocation or arithmetic failure.

### `noxtls_rsa_decrypt_crt_only`

```c
noxtls_return_t noxtls_rsa_decrypt_crt_only(const rsa_key_t *key,
                                            const uint8_t *ciphertext,
                                            uint32_t ciphertext_len,
                                            uint8_t *plaintext,
                                            uint32_t *plaintext_len);
```

Decrypt RSAES-PKCS1-v1_5 ciphertext using only the CRT path (unit-test helper).

Not for production use: prefer `noxtls_rsa_decrypt()`. Parameters are the same as for `noxtls_rsa_decrypt()`.

**Parameters:**

- `key` (in): Full private key with CRT components p, q, dp, dq and qi.
- `ciphertext` (in): Ciphertext, big-endian.
- `ciphertext_len` (in): Must equal key_bytes.
- `plaintext` (out): Receives the message. Caller-allocated.
- `plaintext_len` (in, out): In: capacity of plaintext in bytes. Out: message length.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_FAILED` if the key has no CRT components or decryption fails.

## PKCS#1 v1.5 signatures

### `noxtls_rsa_sign`

```c
noxtls_return_t noxtls_rsa_sign(const rsa_key_t *key,
                                const uint8_t *noxtls_message,
                                uint32_t message_len,
                                uint8_t *signature,
                                uint32_t *signature_len,
                                noxtls_hash_algos_t hash_algo);
```

Sign a message with RSASSA-PKCS1-v1_5: the message is hashed, then signed.

The private-key operation is blinded and fault-checked.

**Parameters:**

- `key` (in): Full private key.
- `noxtls_message` (in): Message bytes. Must not be NULL.
- `message_len` (in): Message length in bytes.
- `signature` (out): Receives key_bytes bytes, big-endian. Caller-allocated.
- `signature_len` (in, out): In: capacity of signature in bytes, at least key_bytes. Out: bytes written (key_bytes).
- `hash_algo` (in): Digest: `NOXTLS_HASH_MD5`, `NOXTLS_HASH_SHA1`, `NOXTLS_HASH_SHA_224`, `NOXTLS_HASH_SHA_256`, `NOXTLS_HASH_SHA_384` or `NOXTLS_HASH_SHA_512`. The digest must be enabled in the build.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` for a public-only or incomplete key. `NOXTLS_RETURN_INVALID_ALGORITHM` for an unknown hash_algo. `NOXTLS_RETURN_NOT_SUPPORTED` for a digest compiled out. `NOXTLS_RETURN_FAILED` if the output buffer is too small or the private-key operation fails.

### `noxtls_rsa_sign_digest`

```c
noxtls_return_t noxtls_rsa_sign_digest(const rsa_key_t *key,
                                       const uint8_t *digest,
                                       uint32_t digest_len,
                                       uint8_t *signature,
                                       uint32_t *signature_len,
                                       noxtls_hash_algos_t hash_algo);
```

Sign a precomputed digest with RSASSA-PKCS1-v1_5.

Same as `noxtls_rsa_sign()` but the caller supplies the digest, for example a running TLS 1.2 transcript hash for CertificateVerify.

**Parameters:**

- `key` (in): Full private key.
- `digest` (in): Digest of the message, computed with hash_algo.
- `digest_len` (in): Digest length in bytes. Must equal the output size of hash_algo (16, 20, 28, 32, 48 or 64).
- `signature` (out): Receives key_bytes bytes, big-endian. Caller-allocated.
- `signature_len` (in, out): In: capacity of signature in bytes, at least key_bytes. Out: bytes written (key_bytes).
- `hash_algo` (in): Digest that produced digest (same set as `noxtls_rsa_sign()`). Selects the DigestInfo prefix.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` for a public-only key or a digest_len that does not match hash_algo. `NOXTLS_RETURN_INVALID_ALGORITHM` for an unknown hash_algo. `NOXTLS_RETURN_FAILED` if the output buffer is too small or the private-key operation fails.

### `noxtls_rsa_verify`

```c
noxtls_return_t noxtls_rsa_verify(const rsa_key_t *key,
                                  const uint8_t *noxtls_message,
                                  uint32_t message_len,
                                  const uint8_t *signature,
                                  uint32_t signature_len,
                                  noxtls_hash_algos_t hash_algo);
```

Verify an RSASSA-PKCS1-v1_5 signature over a message.

**Parameters:**

- `key` (in): Public or full key. Validated before use (odd n, bounded odd e).
- `noxtls_message` (in): Message bytes. Must not be NULL.
- `message_len` (in): Message length in bytes.
- `signature` (in): Signature, big-endian, numerically below n.
- `signature_len` (in): Must equal key_bytes.
- `hash_algo` (in): Digest used by the signer (same set as `noxtls_rsa_sign()`).

**Returns:** `NOXTLS_RETURN_SUCCESS` if the signature is valid. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` for a public key that fails validation. `NOXTLS_RETURN_FAILED` for a wrong signature length, a signature that does not verify, or an internal failure. Treat every value other than `NOXTLS_RETURN_SUCCESS` as an invalid signature.

## RSASSA-PSS signatures

### `noxtls_rsa_sign_pss`

```c
noxtls_return_t noxtls_rsa_sign_pss(const rsa_key_t *key,
                                    const uint8_t *noxtls_message,
                                    uint32_t message_len,
                                    uint8_t *signature,
                                    uint32_t *signature_len,
                                    noxtls_hash_algos_t hash_algo);
```

Sign a message with RSASSA-PSS (RFC 8017), MGF1 with the same hash, salt length equal to the hash length.

This is the form TLS 1.3 uses for CertificateVerify (rsa_pss_rsae_sha256/384/512). The salt comes from the PKC DRBG.

**Parameters:**

- `key` (in): Full private key.
- `noxtls_message` (in): Message bytes. Must not be NULL.
- `message_len` (in): Message length in bytes.
- `signature` (out): Receives key_bytes bytes, big-endian. Caller-allocated.
- `signature_len` (in, out): In: capacity of signature in bytes, at least key_bytes. Out: bytes written (key_bytes).
- `hash_algo` (in): `NOXTLS_HASH_SHA_256`, `NOXTLS_HASH_SHA_384` or `NOXTLS_HASH_SHA_512`.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` for a public-only or incomplete key. `NOXTLS_RETURN_INVALID_ALGORITHM` for any other hash_algo. `NOXTLS_RETURN_FAILED` if the output buffer is too small, the key is too small for the hash and salt, or hashing, random generation, allocation or the private-key operation fails.

### `noxtls_rsa_verify_pss`

```c
noxtls_return_t noxtls_rsa_verify_pss(const rsa_key_t *key,
                                      const uint8_t *noxtls_message,
                                      uint32_t message_len,
                                      const uint8_t *signature,
                                      uint32_t signature_len,
                                      noxtls_hash_algos_t hash_algo);
```

Verify an RSASSA-PSS signature over a message (salt length equal to the hash length).

**Parameters:**

- `key` (in): Public or full key. Validated before use (odd n, bounded odd e).
- `noxtls_message` (in): Message bytes. Must not be NULL.
- `message_len` (in): Message length in bytes.
- `signature` (in): Signature, big-endian, numerically below n.
- `signature_len` (in): Must equal key_bytes.
- `hash_algo` (in): `NOXTLS_HASH_SHA_256`, `NOXTLS_HASH_SHA_384` or `NOXTLS_HASH_SHA_512`.

**Returns:** `NOXTLS_RETURN_SUCCESS` if the signature is valid. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` for a public key that fails validation. `NOXTLS_RETURN_INVALID_ALGORITHM` for any other hash_algo. `NOXTLS_RETURN_FAILED` for a wrong signature length or a signature that does not verify. Treat every value other than `NOXTLS_RETURN_SUCCESS` as an invalid signature.

### `noxtls_rsa_verify_pss_digest`

```c
noxtls_return_t noxtls_rsa_verify_pss_digest(const rsa_key_t *key,
                                             const uint8_t *digest,
                                             uint32_t digest_len,
                                             const uint8_t *signature,
                                             uint32_t signature_len,
                                             noxtls_hash_algos_t hash_algo);
```

Verify an RSASSA-PSS signature against a precomputed digest (salt length equal to the hash length).

**Parameters:**

- `key` (in): Public or full key. Validated before use (odd n, bounded odd e).
- `digest` (in): Digest of the message, computed with hash_algo. Must not be NULL.
- `digest_len` (in): Digest length in bytes. Must equal the output size of hash_algo (32, 48 or 64).
- `signature` (in): Signature, big-endian, numerically below n.
- `signature_len` (in): Must equal key_bytes.
- `hash_algo` (in): `NOXTLS_HASH_SHA_256`, `NOXTLS_HASH_SHA_384` or `NOXTLS_HASH_SHA_512`.

**Returns:** `NOXTLS_RETURN_SUCCESS` if the signature is valid. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` for a digest_len that does not match hash_algo or a public key that fails validation. `NOXTLS_RETURN_INVALID_ALGORITHM` for any other hash_algo. `NOXTLS_RETURN_FAILED` for a wrong signature length or a signature that does not verify.

## Platform big-integer hooks

```c
#include "pkc/rsa/noxtls_bn_platform.h"
```

A port can route modular reduction and modular exponentiation to a hardware accelerator by registering a `noxtls_bn_platform_ops_t` with two optional function pointers, `mod` and `mod_exp`. A hook that cannot handle a request returns `NOXTLS_RETURN_NOT_SUPPORTED` and the portable C code runs instead.

### `noxtls_bn_platform_register`

```c
void noxtls_bn_platform_register(const noxtls_bn_platform_ops_t *ops);
```

Register platform big-integer hooks for modular reduction and modular exponentiation.

Only one provider is active at a time. The big-integer code in `noxtls_bignum`.c tries the registered hook first and falls back to the portable C implementation when the hook is absent or returns `NOXTLS_RETURN_NOT_SUPPORTED`. Not thread safe: register once at startup before any PKC call.

**Parameters:**

- `ops` (in): Hook table, or NULL to clear the registration. Either member may be NULL. The pointer is stored, not copied: the table must stay valid until it is cleared.

### `noxtls_bn_platform_try_mod`

```c
noxtls_return_t noxtls_bn_platform_try_mod(uint8_t *out,
                                           const uint8_t *dividend,
                                           uint32_t dividend_len,
                                           const uint8_t *modulus,
                                           uint32_t modulus_len);
```

Dispatch a modular reduction to the registered platform hook (used by `noxtls_bignum`.c).

**Parameters:**

- `out` (out): Receives dividend mod modulus, modulus_len bytes, big-endian.
- `dividend` (in): Dividend, big-endian.
- `dividend_len` (in): Length of dividend in bytes.
- `modulus` (in): Modulus, big-endian.
- `modulus_len` (in): Length of modulus in bytes.

**Returns:** The hook result, or `NOXTLS_RETURN_NOT_SUPPORTED` when no mod hook is registered. On `NOXTLS_RETURN_NOT_SUPPORTED` the caller uses the portable implementation.

### `noxtls_bn_platform_try_mod_exp`

```c
noxtls_return_t noxtls_bn_platform_try_mod_exp(uint8_t *out,
                                               const uint8_t *base,
                                               const uint8_t *exponent,
                                               uint32_t exponent_len,
                                               const uint8_t *modulus,
                                               uint32_t modulus_len);
```

Dispatch a modular exponentiation to the registered platform hook (used by `noxtls_bignum`.c).

**Parameters:**

- `out` (out): Receives base^exponent mod modulus, modulus_len bytes, big-endian.
- `base` (in): Base, modulus_len bytes, big-endian.
- `exponent` (in): Exponent, big-endian. May be secret: a hook used for private-key operations must be constant time.
- `exponent_len` (in): Length of exponent in bytes.
- `modulus` (in): Modulus, big-endian.
- `modulus_len` (in): Length of modulus in bytes.

**Returns:** The hook result, or `NOXTLS_RETURN_NOT_SUPPORTED` when no mod_exp hook is registered. On `NOXTLS_RETURN_NOT_SUPPORTED` the caller uses the portable implementation.

## Security notes

- Public-key validation. Every public-key operation (`noxtls_rsa_encrypt()`, `noxtls_rsa_verify()`, `noxtls_rsa_verify_pss()`, `noxtls_rsa_verify_pss_digest()`) and `noxtls_rsa_key_init_public()` reject, with `NOXTLS_RETURN_INVALID_PARAM` and before any exponentiation, an even modulus and a public exponent that is even, below 3, or longer than `NOXTLS_RSA_MAX_PUBEXP_BYTES` significant bytes (default 8, so e &lt; 2^64). This bounds the cost of verifying with an untrusted key, for example a certificate in a peer chain that has not been validated yet.
- Private-key operations are blinded, use constant-time reductions modulo the secret primes, and are fault-checked before the result is released.
- Decryption oracle. `noxtls_rsa_decrypt()` unpads in constant time, but its return code still reveals whether the padding was valid. Protocol code must not let an attacker observe that difference. The TLS 1.2 RSA key exchange substitutes a random premaster secret by mask (RFC 5246 section 7.4.7.1).
- Prefer PSS for new signature formats. PKCS#1 v1.5 signatures remain for X.509 and TLS 1.2 interoperability.
- Use at least 2048-bit keys. 1024-bit keys are accepted for legacy interoperability only. MD5 and SHA-1 signatures are accepted by the primitive for the same reason: do not use them for new data.
- Key generation sets the top two bits of each prime, so the modulus always has exactly `key_size` bits. On failure the key components are wiped.
- PKCS#1 v1.5 encryption can carry at most `key_bytes - 11` bytes. Use it to wrap a symmetric key, not to encrypt data.

## See also

- [Certificates](./certs.md) for loading RSA keys and verifying RSA certificate signatures
- [ECC, ECDH and ECDSA](./ecc.md)
- [Common hash API](./hash.md) for `noxtls_hash_algos_t`
- [Return codes](./return_codes.md)

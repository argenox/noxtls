---
sidebar_position: 24
title: Key derivation (HKDF, PBKDF2)
description: "NoxTLS key derivation C API reference: HKDF (RFC 5869) and PBKDF2-HMAC (RFC 8018) for embedded TLS, Matter PASE, and password-based keys."
keywords:
  - noxtls
  - pbkdf2
  - rfc 8018
  - hkdf
  - rfc 5869
  - key derivation
---

# Key derivation (HKDF, PBKDF2)

The `noxtls_kdf` library (`noxtls-lib/kdf`) provides two key-derivation functions:

- HKDF (RFC 5869) turns a high-entropy secret, such as a Diffie-Hellman shared secret, into one or more keys. TLS 1.3 uses it internally.
- PBKDF2 (RFC 8018 section 5.2) turns a password into a key by iterating HMAC. It is a public API since 0.3.0.

Both are built on the NoxTLS [HMAC](./hmac.md) module. Neither allocates memory.

## Header and build flags

```c
#include "noxtls_hkdf.h"    /* HKDF */
#include "noxtls_pbkdf.h"   /* PBKDF2 */
```

| CMake option | `noxtls_config.h` macro | Default | Requires |
|---|---|---|---|
| `NOXTLS_CFG_FEATURE_HKDF` | `NOXTLS_FEATURE_HKDF` | Follows `NOXTLS_CFG_FEATURE_HMAC` (`ON`) | HMAC |
| `NOXTLS_CFG_FEATURE_PBKDF2` | `NOXTLS_FEATURE_PBKDF2` | `OFF` | HMAC |

The CMake target is `noxtls_kdf`. It links `noxtls_mac` and `noxtls_common`.

When PBKDF2 is enabled, X.509 PBES2 private-key decryption (`noxtls_x509_private_key_parse_*_with_password()`) uses `noxtls_pbkdf2_hmac()`. When it is disabled, PBES2 keeps its private PBKDF2-HMAC-SHA1 implementation, so reduced builds behave as before. [Matter PASE](../spake2p.md) requires PBKDF2.

`noxtls_pbkdf2.h` only includes `noxtls_pbkdf.h`, so existing `#include "noxtls_pbkdf2.h"` lines keep working.

## Types and constants

Both functions take a `noxtls_hash_algos_t` identifier that selects the HMAC hash:

| `hash_algo` | HashLen (bytes) | Largest HKDF output (255 x HashLen) |
|---|---|---|
| `NOXTLS_HASH_SHA1` | 20 | 5100 |
| `NOXTLS_HASH_SHA_256` | 32 | 8160 |
| `NOXTLS_HASH_SHA_384` | 48 | 12240 |
| `NOXTLS_HASH_SHA_512` | 64 | 16320 |

| Macro | Value | Meaning |
|---|---|---|
| `NOXTLS_PBKDF2_MIN_ITERATIONS` | `1U` | Smallest accepted iteration count *c* |
| `NOXTLS_PBKDF2_BLOCK_INDEX_SIZE` | `4U` | Size of the big-endian block index INT(i) |
| `NOXTLS_PBKDF2_MAX_PRF_SIZE` | `64U` | Largest supported HMAC output (SHA-512) |

### `noxtls_hkdf_info_part_t`

```c
typedef struct
{
    const uint8_t *data;  /* may be NULL only when len is 0 */
    uint32_t len;
} noxtls_hkdf_info_part_t;
```

One contiguous piece of an HKDF `info` string for `noxtls_hkdf_expand_parts`. The library reads the pieces during the call and does not keep the pointers.

## Example

The program runs RFC 5869 test case 1 (Extract then Expand with SHA-256). When PBKDF2 is enabled in the build, it also derives a 32-byte key from a password and checks it against the known answer.

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_hkdf.h"
#include "noxtls_pbkdf.h"
#include "noxtls_ct.h"

int main(void)
{
    /* RFC 5869 test case 1 (HKDF-SHA-256). */
    static const uint8_t ikm[22] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
    };
    static const uint8_t salt[13] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c
    };
    static const uint8_t info[10] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9
    };
    static const uint8_t expected_okm[42] = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
        0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
        0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
        0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
        0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
        0x58, 0x65
    };
    uint8_t prk[32];
    uint32_t prk_len = (uint32_t)sizeof(prk);
    uint8_t okm[42];
    noxtls_return_t rc;

    rc = noxtls_hkdf_extract(NOXTLS_HASH_SHA_256, salt, (uint32_t)sizeof(salt),
                             ikm, (uint32_t)sizeof(ikm), prk, &prk_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hkdf_expand(NOXTLS_HASH_SHA_256, prk, prk_len,
                                info, (uint32_t)sizeof(info), okm, (uint32_t)sizeof(okm));
    }
    if (rc != NOXTLS_RETURN_SUCCESS || memcmp(okm, expected_okm, sizeof(okm)) != 0) {
        printf("HKDF failed\n");
        return 1;
    }

#if NOXTLS_FEATURE_PBKDF2
    {
        /* PBKDF2-HMAC-SHA-256, password "password", salt "salt", 2 iterations, 32-byte key.
         * Real deployments use a random salt and a far higher iteration count. */
        static const uint8_t password[] = { 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' };
        static const uint8_t pbkdf_salt[] = { 's', 'a', 'l', 't' };
        static const uint8_t expected_dk[32] = {
            0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3,
            0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0, 0x6d, 0xd0,
            0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf,
            0xd6, 0xe2, 0xd8, 0x5a, 0x95, 0x47, 0x4c, 0x43
        };
        uint8_t dk[32];

        rc = noxtls_pbkdf2_hmac(NOXTLS_HASH_SHA_256,
                                password, (uint32_t)sizeof(password),
                                pbkdf_salt, (uint32_t)sizeof(pbkdf_salt),
                                2U, dk, (uint32_t)sizeof(dk));
        if (rc != NOXTLS_RETURN_SUCCESS || memcmp(dk, expected_dk, sizeof(dk)) != 0) {
            printf("PBKDF2 failed\n");
            return 1;
        }
        noxtls_secure_zero(dk, sizeof(dk));
    }
#endif

    noxtls_secure_zero(prk, sizeof(prk));
    noxtls_secure_zero(okm, sizeof(okm));
    printf("ok\n");
    return 0;
}
```

## HKDF functions

### `noxtls_hkdf_extract`

```c
noxtls_return_t noxtls_hkdf_extract(noxtls_hash_algos_t hash_algo,
                                    const uint8_t *salt, uint32_t salt_len,
                                    const uint8_t *ikm, uint32_t ikm_len,
                                    uint8_t *prk, uint32_t *prk_len);
```

HKDF-Extract (RFC 5869 section 2.2): `PRK = HMAC-Hash(salt, IKM)`.

**Parameters:**

- `hash_algo` (in): one of the four identifiers in the table above.
- `salt` (in): optional salt, `salt_len` readable bytes. May be NULL. A NULL or empty salt is replaced by HashLen zero bytes, as the RFC specifies.
- `salt_len` (in): salt length in bytes.
- `ikm` (in): input keying material, `ikm_len` readable bytes. Must not be NULL.
- `ikm_len` (in): length of `ikm` in bytes.
- `prk` (out): receives the pseudorandom key, HashLen bytes. Caller-allocated. Must not be NULL.
- `prk_len` (in, out): on entry, the size of `prk` in bytes. On success, HashLen. Must not be NULL.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if `ikm`, `prk` or `prk_len` is NULL.
- `NOXTLS_RETURN_INVALID_ALGORITHM` if `hash_algo` is not one of the four identifiers.
- `NOXTLS_RETURN_NOT_SUPPORTED` if the selected hash is disabled in the build.
- `NOXTLS_RETURN_FAILED` if `*prk_len` is smaller than HashLen (it is then set to HashLen), or if HMAC fails.

### `noxtls_hkdf_expand`

```c
noxtls_return_t noxtls_hkdf_expand(noxtls_hash_algos_t hash_algo,
                                   const uint8_t *prk, uint32_t prk_len,
                                   const uint8_t *info, uint32_t info_len,
                                   uint8_t *okm, uint32_t okm_len);
```

HKDF-Expand (RFC 5869 section 2.3): derives `okm_len` bytes from a pseudorandom key and a context string.

**Parameters:**

- `hash_algo` (in): one of the four identifiers in the table above.
- `prk` (in): pseudorandom key, `prk_len` readable bytes, normally the output of `noxtls_hkdf_extract`. Must not be NULL.
- `prk_len` (in): length of `prk` in bytes.
- `info` (in): optional context and application specific information, `info_len` readable bytes. May be NULL only when `info_len` is 0.
- `info_len` (in): length of `info` in bytes.
- `okm` (out): receives `okm_len` bytes of output keying material. Caller-allocated. Must not be NULL. Zeroed on failure.
- `okm_len` (in): requested output length in bytes, at most 255 x HashLen. With 0 the call succeeds and writes nothing.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if `prk` or `okm` is NULL.
- `NOXTLS_RETURN_INVALID_ALGORITHM` if `hash_algo` is not one of the four identifiers.
- `NOXTLS_RETURN_NOT_SUPPORTED` if the selected hash is disabled in the build.
- `NOXTLS_RETURN_INVALID_PARAM` if `okm_len` is too large, or `info` is NULL with a non-zero length.
- The HMAC error otherwise.

### `noxtls_hkdf_expand_parts`

```c
noxtls_return_t noxtls_hkdf_expand_parts(noxtls_hash_algos_t hash_algo,
                                         const uint8_t *prk, uint32_t prk_len,
                                         const noxtls_hkdf_info_part_t *parts, uint32_t part_count,
                                         uint8_t *okm, uint32_t okm_len);
```

HKDF-Expand with `info` given as the concatenation of `part_count` pieces, so you do not have to assemble `info` in a buffer. The result and the limits are the same as `noxtls_hkdf_expand` over the concatenated pieces. The PRK is keyed into one HMAC context once for all output blocks.

**Parameters:**

- `hash_algo`, `prk`, `prk_len`, `okm`, `okm_len`: as for `noxtls_hkdf_expand`.
- `parts` (in): array of `part_count` pieces, concatenated in order. May be NULL only when `part_count` is 0. A piece may have a NULL `data` pointer only when its `len` is 0.
- `part_count` (in): number of elements in `parts`.

**Returns:** as for `noxtls_hkdf_expand`. `NOXTLS_RETURN_INVALID_PARAM` also covers a NULL `parts` with a non-zero count and a NULL piece with a non-zero length.

This fragment derives a key with a two-piece `info` (a label and a transcript hash). It assumes `prk`, `transcript_hash` and `key` are defined:

```c
static const uint8_t label[] = { 'k', 'e', 'y' };
noxtls_hkdf_info_part_t parts[2];

parts[0].data = label;
parts[0].len = (uint32_t)sizeof(label);
parts[1].data = transcript_hash;
parts[1].len = 32U;

rc = noxtls_hkdf_expand_parts(NOXTLS_HASH_SHA_256, prk, 32U, parts, 2U, key, 16U);
```

### `hkdf_extract` and `hkdf_expand`

```c
noxtls_return_t hkdf_extract(noxtls_hash_algos_t hash_algo,
                             const uint8_t *salt, uint32_t salt_len,
                             const uint8_t *ikm, uint32_t ikm_len,
                             uint8_t *prk, uint32_t *prk_len);

noxtls_return_t hkdf_expand(noxtls_hash_algos_t hash_algo,
                            const uint8_t *prk, uint32_t prk_len,
                            const uint8_t *info, uint32_t info_len,
                            uint8_t *okm, uint32_t okm_len);
```

Backward-compatible aliases of `noxtls_hkdf_extract` and `noxtls_hkdf_expand`. Use the `noxtls_` names in new code.

## PBKDF2 functions

### `noxtls_pbkdf2_hmac`

```c
noxtls_return_t noxtls_pbkdf2_hmac(noxtls_hash_algos_t hash_algo,
                                   const uint8_t *password, uint32_t password_len,
                                   const uint8_t *salt, uint32_t salt_len,
                                   uint32_t iterations,
                                   uint8_t *dk, uint32_t dk_len);
```

Derives `dk_len` bytes, computed as `DK = T_1 || T_2 || ...` with `T_i = U_1 ^ ... ^ U_c`, `U_1 = PRF(P, S || INT(i))` and each later `U_j = PRF(P, U_(j-1))`. All intermediate PRF blocks are erased before the function returns.

**Parameters:**

- `hash_algo` (in): the HMAC hash. One of `NOXTLS_HASH_SHA1`, `NOXTLS_HASH_SHA_256`, `NOXTLS_HASH_SHA_384` or `NOXTLS_HASH_SHA_512`.
- `password` (in): the password P, `password_len` readable bytes. Not retained. May be NULL only when `password_len` is 0.
- `password_len` (in): password length in bytes.
- `salt` (in): the salt S, `salt_len` readable bytes. May be NULL only when `salt_len` is 0.
- `salt_len` (in): salt length in bytes.
- `iterations` (in): the iteration count *c*. Must be at least `NOXTLS_PBKDF2_MIN_ITERATIONS`.
- `dk` (out): receives `dk_len` bytes. Caller-allocated. Must not be NULL. The buffer is erased on failure.
- `dk_len` (in): requested key length in bytes. Must be non-zero.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if a required pointer is NULL.
- `NOXTLS_RETURN_INVALID_ALGORITHM` for an unsupported hash.
- `NOXTLS_RETURN_NOT_SUPPORTED` for a supported hash that is disabled in the build.
- `NOXTLS_RETURN_INVALID_PARAM` if the iteration count or the output length is zero.
- `NOXTLS_RETURN_FAILED` if the HMAC primitive fails.

The run time is proportional to `iterations` and to the number of output blocks (`dk_len` divided by HashLen, rounded up). The call does not yield, so on a small microcontroller a high iteration count blocks the calling task for a noticeable time.

### `noxtls_pbkdf2_self_test`

```c
noxtls_return_t noxtls_pbkdf2_self_test(void);
```

Runs the PBKDF2-HMAC-SHA1 known-answer tests from RFC 6070 section 2 (c = 1 and c = 2). Builds without SHA-1 run the same two cases with PBKDF2-HMAC-SHA256.

**Returns:** `NOXTLS_RETURN_SUCCESS` when all vectors match. `NOXTLS_RETURN_NOT_SUPPORTED` when neither SHA-1 nor SHA-256 is compiled in. `NOXTLS_RETURN_FAILED` otherwise.

## Security notes

- HKDF is for inputs that already have high entropy. Do not use it on passwords. Use PBKDF2 for passwords.
- Choose the PBKDF2 iteration count and salt for your threat model. RFC 8018 accepts any *c* of 1 or more, but low counts give weak protection for human-chosen passwords. Use a random salt of at least 16 bytes that is unique per password.
- Give each derived key its own HKDF `info` string so that keys for different purposes are independent.
- Erase derived keys with `noxtls_secure_zero` when you no longer need them.
- Each call uses an HMAC context on its own stack, so HKDF and PBKDF2 are reentrant and can run alongside other HMAC computations. The `NOXTLS_HMAC_SHA256_SHARED_STATE` option is deprecated and has no effect.

## See also

- [HMAC](./hmac.md)
- [Message digest overview](./mdigest.md)
- [DRBG](./drbg.md) for generating salts and keys
- [SPAKE2+ and Matter PASE](../spake2p.md)
- [Return codes](./return_codes.md)

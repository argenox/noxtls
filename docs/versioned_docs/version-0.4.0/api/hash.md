---
sidebar_position: 25
title: "Common hash API"
description: "Common hash API C API reference for NoxTLS: functions, parameters and return values."
---

# Common hash API

The common hash API hashes with an algorithm chosen at run time. `noxtls_sha_init` takes a `noxtls_hash_algos_t` identifier and `noxtls_sha_update` and `noxtls_sha_finish` dispatch to the matching implementation. Use it when the digest comes from configuration or protocol negotiation. When the algorithm is fixed at compile time, calling the per-algorithm functions directly lets the linker drop the unused hashes.

## Header and build flags

```c
#include "noxtls_sha.h"   /* noxtls_sha_ctx_t and noxtls_sha_init, update, finish */
#include "noxtls_hash.h"  /* noxtls_hash_algos_t and the NOXTLS_HASH_ identifiers */
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_HASH` (default `ON`), plus the option of each algorithm you use |
| Preprocessor macro | `NOXTLS_FEATURE_HASH` |
| CMake target | `noxtls_hash` |

## Sizes and types

### `noxtls_hash_algos_t`

`noxtls_hash_algos_t` is a `uint32_t`. The identifiers are macros, not enumerators.

| Identifier | Algorithm | Digest (bytes) | Feature option | Page |
|---|---|---|---|---|
| `NOXTLS_HASH_MD4` | MD4 | 16 | `NOXTLS_CFG_FEATURE_MD4` | [MD4](./md4.md) |
| `NOXTLS_HASH_MD5` | MD5 | 16 | `NOXTLS_CFG_FEATURE_MD5` | [MD5](./md5.md) |
| `NOXTLS_HASH_SHA1` | SHA-1 | 20 | `NOXTLS_CFG_FEATURE_SHA1` | [SHA-1](./sha1.md) |
| `NOXTLS_HASH_SHA_224` | SHA-224 | 28 | `NOXTLS_CFG_FEATURE_SHA224` | [SHA-256](./sha256.md) |
| `NOXTLS_HASH_SHA_256` | SHA-256 | 32 | `NOXTLS_CFG_FEATURE_SHA256` | [SHA-256](./sha256.md) |
| `NOXTLS_HASH_SHA_384` | SHA-384 | 48 | `NOXTLS_CFG_FEATURE_SHA384` | [SHA-512](./sha512.md) |
| `NOXTLS_HASH_SHA_512` | SHA-512 | 64 | `NOXTLS_CFG_FEATURE_SHA512` | [SHA-512](./sha512.md) |
| `NOXTLS_HASH_SHA_512_224` | SHA-512/224 | 28 | `NOXTLS_CFG_FEATURE_SHA384` or `NOXTLS_CFG_FEATURE_SHA512` | [SHA-512](./sha512.md) |
| `NOXTLS_HASH_SHA_512_256` | SHA-512/256 | 32 | `NOXTLS_CFG_FEATURE_SHA384` or `NOXTLS_CFG_FEATURE_SHA512` | [SHA-512](./sha512.md) |
| `NOXTLS_HASH_SHA3_224` | SHA3-224 | 28 | `NOXTLS_CFG_FEATURE_SHA3` | [SHA-3](./sha3.md) |
| `NOXTLS_HASH_SHA3_256` | SHA3-256 | 32 | `NOXTLS_CFG_FEATURE_SHA3` | [SHA-3](./sha3.md) |
| `NOXTLS_HASH_SHA3_384` | SHA3-384 | 48 | `NOXTLS_CFG_FEATURE_SHA3` | [SHA-3](./sha3.md) |
| `NOXTLS_HASH_SHA3_512` | SHA3-512 | 64 | `NOXTLS_CFG_FEATURE_SHA3` | [SHA-3](./sha3.md) |
| `NOXTLS_HASH_RIPEMD160` | RIPEMD-160 | 20 | `NOXTLS_CFG_FEATURE_RIPEMD160` | [RIPEMD-160](./ripemd160.md) |
| `NOXTLS_HASH_BLAKE2S_256` | BLAKE2s-256 | 32 | `NOXTLS_CFG_FEATURE_BLAKE2` | [BLAKE2](./blake2.md) |
| `NOXTLS_HASH_BLAKE2B_512` | BLAKE2b-512 | 64 | `NOXTLS_CFG_FEATURE_BLAKE2` | [BLAKE2](./blake2.md) |

An identifier whose algorithm is disabled in the build makes `noxtls_sha_init` return `NOXTLS_RETURN_NOT_SUPPORTED`. There is no function that returns the digest length for an identifier, so take it from this table. A 64-byte output buffer fits every algorithm.

### `noxtls_sha_ctx_t`

`noxtls_sha_ctx_t` is a tagged union: the `algo` field selects which member is live. Its size is that of the largest hash enabled in the build (216 bytes on a 64-bit host with the default options). Use `sizeof(noxtls_sha_ctx_t)` and do not hard-code the size. Code that is linked with the library must be compiled with the same `NOXTLS_FEATURE_*` hash switches, otherwise the context layout differs.

The context is a plain structure that you allocate (stack, static or heap). The library never allocates memory for hashing and keeps no pointer to your data after a call returns. A context is not thread safe: use one context per computation and do not share it between threads without a lock.

`noxtls_sha_update` rejects a NULL data pointer even when the length is 0.

## Example

The helper hashes one buffer with an algorithm passed as an argument. The program checks it against the SHA-384 test vector for `"abc"`.

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_sha.h"

/* Hash one buffer with an algorithm chosen at run time. Returns the digest length, or 0 on error. */
static uint32_t hash_buffer(noxtls_hash_algos_t algo, uint32_t digest_len,
                            const uint8_t *data, uint32_t len, uint8_t out[64])
{
    noxtls_sha_ctx_t ctx;

    if (noxtls_sha_init(&ctx, algo) != NOXTLS_RETURN_SUCCESS ||
        noxtls_sha_update(&ctx, data, len) != NOXTLS_RETURN_SUCCESS ||
        noxtls_sha_finish(&ctx, out) != NOXTLS_RETURN_SUCCESS) {
        return 0U;
    }
    return digest_len;
}

int main(void)
{
    /* SHA-384("abc") */
    static const uint8_t expected[48] = {
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b,
        0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
        0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63,
        0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
        0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23,
        0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7
    };
    static const uint8_t msg[] = { 'a', 'b', 'c' };
    uint8_t digest[64]; /* large enough for every supported algorithm */
    uint32_t n;
    uint32_t i;

    n = hash_buffer(NOXTLS_HASH_SHA_384, 48U, msg, (uint32_t)sizeof(msg), digest);
    if (n == 0U) {
        printf("hash failed\n");
        return 1;
    }
    for (i = 0U; i < n; i++) {
        printf("%02x", digest[i]);
    }
    printf("\n");

    if (memcmp(digest, expected, sizeof(expected)) != 0) {
        printf("mismatch\n");
        return 1;
    }
    printf("ok\n");
    return 0;
}
```

## Other functions on this page

`noxtls_add_padding_length` and `noxtls_add_padding_length_little` are padding helpers used by the hash implementations. Applications do not need them. `noxtls_print_hash` prints a digest as hex through `noxtls_debug_printf`.

## Security notes

- MD4, MD5, SHA-1 and RIPEMD-160 are legacy algorithms. If the identifier comes from a peer or a file, check it against an allow list before you call `noxtls_sha_init`.
- A plain hash is not a MAC. To authenticate data with a key, use [HMAC](./hmac.md).
- SHAKE128 and SHAKE256 are not reachable through this API. See [SHA-3](./sha3.md).

## See also

- [Message digest overview](./mdigest.md)
- [HMAC](./hmac.md) and [key derivation](./kdf.md)
- [Return codes](./return_codes.md)

## API

### `noxtls_add_padding_length`

```c
void noxtls_add_padding_length(uint8_t * data, uint32_t block_size, uint64_t length, uint8_t length_size);
```

Write a big-endian message bit length into the tail of a padding block.

Internal helper shared by the SHA-1, SHA-2 and other Merkle-Damgard hashes. Applications do not need it. The bit length is length times 8. If length_size is larger than 8, the leading bytes of the field are set to zero. The call does nothing if data is NULL, block_size or length_size is 0, or length_size is larger than block_size.

**Parameters:**

- `data` (in, out): Block buffer of block_size bytes. Only the last length_size bytes are written.
- `block_size` (in): Size of data in bytes (64 for SHA-256, 128 for SHA-512).
- `length` (in): Message length in bytes.
- `length_size` (in): Size of the length field in bytes (8 or 16).

### `noxtls_add_padding_length_little`

```c
void noxtls_add_padding_length_little(uint8_t * data, uint32_t block_size, uint64_t length, uint8_t length_size);
```

Write a little-endian message bit length into the tail of a padding block.

Internal helper for MD4, MD5 and RIPEMD-160 style padding. Applications do not need it. The bit length is length times 8. The call does nothing if data is NULL, block_size or length_size is 0, or length_size is larger than block_size.

**Parameters:**

- `data` (in, out): Block buffer of block_size bytes. Only the last length_size bytes are written.
- `block_size` (in): Size of data in bytes.
- `length` (in): Message length in bytes.
- `length_size` (in): Size of the length field in bytes (8).

### `noxtls_print_hash`

```c
void noxtls_print_hash(const uint8_t * hash, uint16_t len);
```

Print a digest as lowercase hex followed by a newline.

Output goes through noxtls_debug_printf. The call does nothing if hash is NULL or len is 0.

**Parameters:**

- `hash` (in): Digest bytes, len readable bytes.
- `len` (in): Number of bytes to print.

### `noxtls_sha_init`

```c
noxtls_return_t noxtls_sha_init(noxtls_sha_ctx_t * ctx, noxtls_hash_algos_t algo);
```

Start a hash computation with the algorithm selected at run time.

Stores algo in the context and calls the matching per-algorithm init function. Use this entry point when the digest is chosen by configuration or negotiation. Every noxtls_hash_algos_t value is accepted if its feature flag is enabled in the build.

**Parameters:**

- `ctx` (out): Caller-allocated generic hash context. Previous contents are overwritten. Must not be NULL.
- `algo` (in): One of the NOXTLS_HASH_ identifiers, for example NOXTLS_HASH_SHA_256.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL. NOXTLS_RETURN_NOT_SUPPORTED if algo is unknown or its algorithm is disabled in this build.

### `noxtls_sha_update`

```c
noxtls_return_t noxtls_sha_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Absorb message bytes into a computation started with noxtls_sha_init.

May be called any number of times before noxtls_sha_finish.

**Parameters:**

- `ctx` (in, out): Context initialised by noxtls_sha_init. Must not be NULL.
- `data` (in): Message bytes, len readable bytes. Not retained. Must not be NULL, even when len is 0.
- `len` (in): Number of bytes in data.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or data is NULL. NOXTLS_RETURN_NOT_SUPPORTED if the algorithm stored in ctx is unknown or disabled in this build. Otherwise the code returned by the per-algorithm update function.

### `noxtls_sha_finish`

```c
noxtls_return_t noxtls_sha_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
```

Finish a computation started with noxtls_sha_init and write the digest.

The digest length depends on the algorithm stored in the context: 16 bytes for MD4 and MD5, 20 for SHA-1 and RIPEMD-160, 28 for SHA-224, SHA-512/224 and SHA3-224, 32 for SHA-256, SHA-512/256, SHA3-256 and BLAKE2s-256, 48 for SHA-384 and SHA3-384, 64 for SHA-512, SHA3-512 and BLAKE2b-512. Initialise the context again before reuse.

**Parameters:**

- `ctx` (in, out): Context that received the whole message. Must not be NULL.
- `hash` (out): Receives the digest. Caller-allocated. A 64-byte buffer fits every algorithm. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL. NOXTLS_RETURN_NOT_SUPPORTED if the algorithm stored in ctx is unknown or disabled in this build. Otherwise the code returned by the per-algorithm finish function.


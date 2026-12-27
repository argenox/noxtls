---
sidebar_position: 22
title: "SHA-3"
description: "SHA-3 C API reference for NoxTLS: functions, parameters and return values."
---

# SHA-3

SHA-3 (FIPS 202) is the Keccak sponge family. This module provides the four fixed-length hashes SHA3-224, SHA3-256, SHA3-384 and SHA3-512, and the two extendable-output functions (XOFs) SHAKE128 and SHAKE256. Ed448, ML-KEM, ML-DSA and SLH-DSA use SHAKE internally.

## Header and build flags

```c
#include "noxtls_sha3.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_SHA3` (default `ON`), requires `NOXTLS_CFG_FEATURE_HASH` |
| Preprocessor macro | `NOXTLS_FEATURE_SHA3` |
| CMake target | `noxtls_hash` |

## Sizes and types

| Function | Init call | Output length | Rate (block) |
|---|---|---|---|
| SHA3-224 | `noxtls_sha3_224_init` | `HASH_SHA3_224_OUT_LEN`, 28 bytes | 144 bytes |
| SHA3-256 | `noxtls_sha3_256_init` | `HASH_SHA3_256_OUT_LEN`, 32 bytes | 136 bytes |
| SHA3-384 | `noxtls_sha3_384_init` | `HASH_SHA3_384_OUT_LEN`, 48 bytes | 104 bytes |
| SHA3-512 | `noxtls_sha3_512_init` | `HASH_SHA3_512_OUT_LEN`, 64 bytes | 72 bytes |
| SHAKE128 | `noxtls_shake128_init` | any length | 168 bytes |
| SHAKE256 | `noxtls_shake256_init` | any length | 136 bytes |

All six functions use the context type `noxtls_sha3_ctx_t`, which holds the 200-byte Keccak state and a few counters. The context is a plain structure that you allocate (stack, static or heap). The library never allocates memory for hashing and keeps no pointer to your data after a call returns. A context is not thread safe: use one context per computation and do not share it between threads without a lock.

The algorithm identifiers for the fixed-length functions are `NOXTLS_HASH_SHA3_224`, `NOXTLS_HASH_SHA3_256`, `NOXTLS_HASH_SHA3_384` and `NOXTLS_HASH_SHA3_512` (type `noxtls_hash_algos_t`). SHAKE has no identifier and is not reachable through the [common hash API](./hash.md).

## Call order

Fixed-length SHA-3:

1. Call one of the `noxtls_sha3_NNN_init` functions.
2. Call `noxtls_sha3_update` any number of times.
3. Call `noxtls_sha3_finish` once. The context is then finished. Call init again to reuse it.

SHAKE128 and SHAKE256:

1. Call `noxtls_shake128_init` or `noxtls_shake256_init`.
2. Call the matching `update` function any number of times.
3. Call the matching `final` function once. It ends the absorb phase.
4. Call the matching `squeeze` function as many times as you need. Each call continues the output stream where the previous call stopped.

Calling `update` after `final`, or `squeeze` before `final`, returns `NOXTLS_RETURN_FAILED`. Do not mix SHAKE128 and SHAKE256 calls on one context.

## Example

The program hashes `"abc"` with SHA3-256, then reads 32 bytes of SHAKE128 output in two 16-byte calls.

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_sha3.h"

static void print_hex(const char *label, const uint8_t *p, uint32_t n)
{
    uint32_t i;
    printf("%s", label);
    for (i = 0U; i < n; i++) {
        printf("%02x", p[i]);
    }
    printf("\n");
}

int main(void)
{
    /* SHA3-256("abc") */
    static const uint8_t expected_sha3[HASH_SHA3_256_OUT_LEN] = {
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2,
        0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
        0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b,
        0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32
    };
    /* First 32 bytes of SHAKE128("abc") */
    static const uint8_t expected_shake[32] = {
        0x58, 0x81, 0x09, 0x2d, 0xd8, 0x18, 0xbf, 0x5c,
        0xf8, 0xa3, 0xdd, 0xb7, 0x93, 0xfb, 0xcb, 0xa7,
        0x40, 0x97, 0xd5, 0xc5, 0x26, 0xa6, 0xd3, 0x5f,
        0x97, 0xb8, 0x33, 0x51, 0x94, 0x0f, 0x2c, 0xc8
    };
    static const uint8_t msg[] = { 'a', 'b', 'c' };
    noxtls_sha3_ctx_t ctx;
    uint8_t digest[HASH_SHA3_256_OUT_LEN];
    uint8_t xof[32];

    /* Fixed-length SHA-3: init, update, finish. */
    if (noxtls_sha3_256_init(&ctx) != NOXTLS_RETURN_SUCCESS ||
        noxtls_sha3_update(&ctx, msg, (uint32_t)sizeof(msg)) != NOXTLS_RETURN_SUCCESS ||
        noxtls_sha3_finish(&ctx, digest) != NOXTLS_RETURN_SUCCESS) {
        printf("SHA3-256 failed\n");
        return 1;
    }
    print_hex("SHA3-256: ", digest, (uint32_t)sizeof(digest));

    /* SHAKE: init, update, final, then squeeze as many times as needed.
     * Two 16-byte reads return the same bytes as one 32-byte read. */
    if (noxtls_shake128_init(&ctx) != NOXTLS_RETURN_SUCCESS ||
        noxtls_shake128_update(&ctx, msg, (uint32_t)sizeof(msg)) != NOXTLS_RETURN_SUCCESS ||
        noxtls_shake128_final(&ctx) != NOXTLS_RETURN_SUCCESS ||
        noxtls_shake128_squeeze(&ctx, &xof[0], 16U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_shake128_squeeze(&ctx, &xof[16], 16U) != NOXTLS_RETURN_SUCCESS) {
        printf("SHAKE128 failed\n");
        return 1;
    }
    print_hex("SHAKE128: ", xof, (uint32_t)sizeof(xof));

    if (memcmp(digest, expected_sha3, sizeof(digest)) != 0 ||
        memcmp(xof, expected_shake, sizeof(xof)) != 0) {
        printf("mismatch\n");
        return 1;
    }
    printf("ok\n");
    return 0;
}
```

## Security notes

- SHAKE128 provides at most 128-bit security and SHAKE256 at most 256-bit security, whatever the output length. Read at least twice the target security level in bits (32 bytes for 128-bit collision resistance).
- A plain hash is not a MAC. The [HMAC API](./hmac.md) does not accept SHA-3 digests, and NoxTLS has no KMAC.
- `noxtls_sha3_verify` compares in constant time and wipes its temporary state.
- `noxtls_sha3_set_debug` prints internal state. Do not enable it in production.

## See also

- [SHA-256](./sha256.md) and [SHA-512](./sha512.md)
- [Common hash API](./hash.md)
- [Return codes](./return_codes.md)

## API

### `noxtls_sha3_224_init`

```c
noxtls_return_t noxtls_sha3_224_init(noxtls_sha3_ctx_t * ctx);
```

Start a new SHA3-224 computation (FIPS 202).

Zeroes the context and selects a rate of 144 bytes and a 28-byte digest. Call it again to reuse the context for another message.

**Parameters:**

- `ctx` (out): Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_sha3_256_init`

```c
noxtls_return_t noxtls_sha3_256_init(noxtls_sha3_ctx_t * ctx);
```

Start a new SHA3-256 computation (FIPS 202).

Zeroes the context and selects a rate of 136 bytes and a 32-byte digest. Call it again to reuse the context for another message.

**Parameters:**

- `ctx` (out): Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_sha3_384_init`

```c
noxtls_return_t noxtls_sha3_384_init(noxtls_sha3_ctx_t * ctx);
```

Start a new SHA3-384 computation (FIPS 202).

Zeroes the context and selects a rate of 104 bytes and a 48-byte digest. Call it again to reuse the context for another message.

**Parameters:**

- `ctx` (out): Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_sha3_512_init`

```c
noxtls_return_t noxtls_sha3_512_init(noxtls_sha3_ctx_t * ctx);
```

Start a new SHA3-512 computation (FIPS 202).

Zeroes the context and selects a rate of 72 bytes and a 64-byte digest. Call it again to reuse the context for another message.

**Parameters:**

- `ctx` (out): Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_sha3_update`

```c
noxtls_return_t noxtls_sha3_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Absorb message bytes into a SHA3-224, SHA3-256, SHA3-384 or SHA3-512 computation.

May be called any number of times between one of the noxtls_sha3_NNN_init functions and noxtls_sha3_finish. Input is XORed directly into the Keccak state, so no separate block buffer is kept.

**Parameters:**

- `ctx` (in, out): Context initialised by a noxtls_sha3_NNN_init function. Must not be NULL.
- `data` (in): Message bytes, len readable bytes. Not retained. May be NULL only when len is 0.
- `len` (in): Number of bytes in data. 0 is allowed and does nothing.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero. NOXTLS_RETURN_FAILED if the context was already finished or is not initialised.

### `noxtls_sha3_finish`

```c
noxtls_return_t noxtls_sha3_finish(noxtls_sha3_ctx_t * ctx, uint8_t * hash);
```

Apply SHA-3 padding, run the final permutation and write the digest.

The digest length is fixed by the init function: 28, 32, 48 or 64 bytes. The context is marked finished. Initialise it again before reuse.

**Parameters:**

- `ctx` (in, out): Context that received the whole message. Must not be NULL.
- `hash` (out): Receives the digest (HASH_SHA3_224_OUT_LEN, HASH_SHA3_256_OUT_LEN, HASH_SHA3_384_OUT_LEN or HASH_SHA3_512_OUT_LEN bytes). Caller-allocated. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL. NOXTLS_RETURN_FAILED if the context was already finished.

### `noxtls_shake128_init`

```c
noxtls_return_t noxtls_shake128_init(noxtls_sha3_ctx_t * ctx);
```

Start a new SHAKE128 extendable-output computation (FIPS 202).

Zeroes the context and selects a rate of 168 bytes (128-bit security strength). The call order is init, update (any number of times), final (once), squeeze (any number of times).

**Parameters:**

- `ctx` (out): Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_shake128_update`

```c
noxtls_return_t noxtls_shake128_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Absorb input bytes into a SHAKE128 computation.

**Parameters:**

- `ctx` (in, out): Context initialised by noxtls_shake128_init and not yet finalised. Must not be NULL.
- `data` (in): Input bytes, len readable bytes. Not retained. May be NULL only when len is 0.
- `len` (in): Number of bytes in data. 0 is allowed and does nothing.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero. NOXTLS_RETURN_FAILED if noxtls_shake128_final was already called or the context is not initialised.

### `noxtls_shake128_final`

```c
noxtls_return_t noxtls_shake128_final(noxtls_sha3_ctx_t * ctx);
```

End the absorb phase of a SHAKE128 computation.

Applies the SHAKE padding and switches the context to the squeeze phase. Calling it again on a finalised context does nothing and returns success.

**Parameters:**

- `ctx` (in, out): Context initialised by noxtls_shake128_init. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_shake128_squeeze`

```c
noxtls_return_t noxtls_shake128_squeeze(noxtls_sha3_ctx_t * ctx, uint8_t * out, uint32_t out_len);
```

Read output bytes from a finalised SHAKE128 computation.

Can be called repeatedly. Successive calls continue the same output stream, so two calls for 16 bytes return the same 32 bytes as one call for 32 bytes.

**Parameters:**

- `ctx` (in, out): Context finalised by noxtls_shake128_final. Must not be NULL.
- `out` (out): Receives out_len bytes. Caller-allocated. May be NULL only when out_len is 0.
- `out_len` (in): Number of output bytes to produce. Any length.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or out is NULL with out_len non-zero. NOXTLS_RETURN_FAILED if noxtls_shake128_final has not been called.

### `noxtls_shake256_init`

```c
noxtls_return_t noxtls_shake256_init(noxtls_sha3_ctx_t * ctx);
```

Start a new SHAKE256 extendable-output computation (FIPS 202).

Zeroes the context and selects a rate of 136 bytes (256-bit security strength). The call order is init, update (any number of times), final (once), squeeze (any number of times).

**Parameters:**

- `ctx` (out): Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_shake256_update`

```c
noxtls_return_t noxtls_shake256_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Absorb input bytes into a SHAKE256 computation.

**Parameters:**

- `ctx` (in, out): Context initialised by noxtls_shake256_init and not yet finalised. Must not be NULL.
- `data` (in): Input bytes, len readable bytes. Not retained. May be NULL only when len is 0.
- `len` (in): Number of bytes in data. 0 is allowed and does nothing.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero. NOXTLS_RETURN_FAILED if noxtls_shake256_final was already called or the context is not initialised.

### `noxtls_shake256_final`

```c
noxtls_return_t noxtls_shake256_final(noxtls_sha3_ctx_t * ctx);
```

End the absorb phase of a SHAKE256 computation.

Applies the SHAKE padding and switches the context to the squeeze phase. Calling it again on a finalised context does nothing and returns success.

**Parameters:**

- `ctx` (in, out): Context initialised by noxtls_shake256_init. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_shake256_squeeze`

```c
noxtls_return_t noxtls_shake256_squeeze(noxtls_sha3_ctx_t * ctx, uint8_t * out, uint32_t out_len);
```

Read output bytes from a finalised SHAKE256 computation.

Can be called repeatedly. Successive calls continue the same output stream, so two calls for 16 bytes return the same 32 bytes as one call for 32 bytes.

**Parameters:**

- `ctx` (in, out): Context finalised by noxtls_shake256_final. Must not be NULL.
- `out` (out): Receives out_len bytes. Caller-allocated. May be NULL only when out_len is 0.
- `out_len` (in): Number of output bytes to produce. Any length.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or out is NULL with out_len non-zero. NOXTLS_RETURN_FAILED if noxtls_shake256_final has not been called.

### `noxtls_sha3_verify`

```c
noxtls_return_t noxtls_sha3_verify(const uint8_t * data, uint32_t len, const uint8_t * expected, noxtls_hash_algos_t algo);
```

Hash a buffer with a SHA-3 fixed-length function in one call and compare with an expected digest.

The comparison is constant time (noxtls_ct_equal). The temporary context and digest are zeroed before returning.

**Parameters:**

- `data` (in): Message bytes, len readable bytes. May be NULL only when len is 0.
- `len` (in): Number of bytes in data.
- `expected` (in): Expected digest, 28, 32, 48 or 64 readable bytes as selected by algo. Must not be NULL.
- `algo` (in): NOXTLS_HASH_SHA3_224, NOXTLS_HASH_SHA3_256, NOXTLS_HASH_SHA3_384 or NOXTLS_HASH_SHA3_512.

**Returns:** NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_NOT_SUPPORTED if algo names a hash that is not SHA-3. NOXTLS_RETURN_FAILED if the digests differ, algo is unknown or hashing failed.

### `noxtls_sha3_set_debug`

```c
void noxtls_sha3_set_debug(uint8_t lvl);
```

Set the debug trace level of the SHA-3 module.

The level is one process-wide variable with no locking. A level above 0 prints internal state (padded blocks, chaining values, digests) through noxtls_debug_printf, so it can expose the data being hashed. Leave it at 0 in production builds.

**Parameters:**

- `lvl` (in): 0 disables tracing (default). Any non-zero value enables it.


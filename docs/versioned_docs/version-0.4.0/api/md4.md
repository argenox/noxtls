---
sidebar_position: 17
title: "MD4"
description: "MD4 C API reference for NoxTLS: functions, parameters and return values."
---

# MD4

:::warning

MD4 is broken. Collisions can be found by hand, so do not use it for signatures, integrity protection or password storage. NoxTLS includes it only for legacy protocols that still require it, and it is disabled by default.

:::

MD4 (RFC 1320) is a 128-bit hash designed by Ron Rivest in 1990. It processes the message in 512-bit blocks with three rounds of 32-bit additions, rotations and XOR operations. MD5 and SHA-1 are later designs of the same family.

## Header and build flags

```c
#include "noxtls_md4.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_MD4` (default `OFF`), requires `NOXTLS_CFG_FEATURE_HASH` |
| Preprocessor macro | `NOXTLS_FEATURE_MD4` |
| CMake target | `noxtls_hash` |

Configure with `-DNOXTLS_CFG_FEATURE_MD4=ON` to build this module. With the option off, the functions are not compiled and `noxtls_sha_init(ctx, NOXTLS_HASH_MD4)` returns `NOXTLS_RETURN_NOT_SUPPORTED`.

## Sizes and types

| Item | Value |
|---|---|
| Digest size | `HASH_MD4_OUT_LEN`, 16 bytes |
| Block size | `HASH_MD4_BLOCK_SIZE`, 64 bytes |
| Context type | `noxtls_sha_ctx_t` (shared generic hash context, see [Common hash API](./hash.md)) |
| Largest single update | 0x7FFFFFFF bytes |

The context is a plain structure that you allocate (stack, static or heap). The library never allocates memory for hashing and keeps no pointer to your data after a call returns. A context is not thread safe: use one context per computation and do not share it between threads without a lock.

## Example

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_md4.h"

int main(void)
{
    /* MD4("abc") */
    static const uint8_t expected[HASH_MD4_OUT_LEN] = {
        0xa4, 0x48, 0x01, 0x7a, 0xaf, 0x21, 0xd8, 0x52,
        0x5f, 0xc1, 0x0a, 0xe8, 0x7a, 0xa6, 0x72, 0x9d
    };
    static const uint8_t msg[] = { 'a', 'b', 'c' };
    noxtls_sha_ctx_t ctx;
    uint8_t digest[HASH_MD4_OUT_LEN];
    uint32_t i;

    /* Streaming: the message can arrive in any number of pieces. */
    if (noxtls_md4_init(&ctx) != NOXTLS_RETURN_SUCCESS ||
        noxtls_md4_update(&ctx, &msg[0], 1U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_md4_update(&ctx, &msg[1], 2U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_md4_finish(&ctx, digest) != NOXTLS_RETURN_SUCCESS) {
        printf("hash failed\n");
        return 1;
    }

    for (i = 0U; i < sizeof(digest); i++) {
        printf("%02x", digest[i]);
    }
    printf("\n");

    if (memcmp(digest, expected, sizeof(digest)) != 0) {
        printf("mismatch\n");
        return 1;
    }
    printf("ok\n");
    return 0;
}
```

## Security notes

- Do not use MD4 in new designs. Use [SHA-256](./sha256.md), [SHA-512](./sha512.md) or [SHA-3](./sha3.md).
- `noxtls_md4_verify` compares with `memcmp`, which is not constant time. It is a self-test helper, not a MAC check.

## See also

- [Message digest overview](./mdigest.md)
- [Common hash API](./hash.md)
- [Return codes](./return_codes.md)

## API

### `noxtls_md4_set_debug`

```c
void noxtls_md4_set_debug(uint8_t lvl);
```

Set the debug trace level of the MD4 module.

The level is one process-wide variable with no locking. A level above 0 prints internal state (padded blocks, chaining values, digests) through noxtls_debug_printf, so it can expose the data being hashed. Leave it at 0 in production builds.

**Parameters:**

- `lvl` (in): 0 disables tracing (default). Any non-zero value enables it.

### `noxtls_md4_init`

```c
noxtls_return_t noxtls_md4_init(noxtls_sha_ctx_t * ctx);
```

Start a new MD4 computation (RFC 1320).

Sets the context tag to NOXTLS_HASH_MD4, loads the initial chaining value and clears the block buffer. Call it again to reuse the context for another message.

**Parameters:**

- `ctx` (out): Caller-allocated generic hash context. Previous contents are overwritten. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_md4_update`

```c
noxtls_return_t noxtls_md4_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Absorb message bytes into an MD4 computation.

May be called any number of times between noxtls_md4_init and noxtls_md4_finish. Bytes that do not fill a 64-byte block are buffered in the context.

**Parameters:**

- `ctx` (in, out): Context initialised by noxtls_md4_init. Must not be NULL.
- `data` (in): Message bytes, len readable bytes. Not retained. A NULL pointer is treated as an empty input and returns success.
- `len` (in): Number of bytes in data. At most 0x7FFFFFFF per call. 0 is allowed and does nothing.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL. NOXTLS_RETURN_INVALID_PARAM if len exceeds 0x7FFFFFFF or the total message length counter would overflow.

### `noxtls_md4_finish`

```c
noxtls_return_t noxtls_md4_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
```

Pad the message, finish the MD4 computation and write the digest.

After this call the context must be initialised again before it is reused.

**Parameters:**

- `ctx` (in, out): Context that received the whole message. Must not be NULL.
- `hash` (out): Receives HASH_MD4_OUT_LEN (16) bytes. Caller-allocated. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL. NOXTLS_RETURN_FAILED if the internal block processing fails.

### `noxtls_md4_verify`

```c
noxtls_return_t noxtls_md4_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
```

Hash a buffer with MD4 in one call and compare the result with an expected digest.

Intended for self tests. The comparison uses memcmp and is not constant time, so do not use it to check secret values.

**Parameters:**

- `data` (in): Message bytes, len readable bytes. May be NULL when len is 0.
- `len` (in): Number of bytes in data. At most 0x7FFFFFFF.
- `expected` (in): Expected digest, HASH_MD4_OUT_LEN (16) readable bytes. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_FAILED if they differ or hashing failed.


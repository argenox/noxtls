---
sidebar_position: 19
title: "SHA-1"
description: "SHA-1 C API reference for NoxTLS: functions, parameters and return values."
---

# SHA-1

:::warning

SHA-1 is broken for collision resistance. Practical collision and chosen-prefix attacks exist, so do not use it for signatures or certificates in new designs. NoxTLS keeps it for legacy interoperability.

:::

SHA-1 (FIPS 180-4) is a 160-bit hash that processes the message in 512-bit blocks.

## Header and build flags

```c
#include "noxtls_sha1.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_SHA1` (default `ON`), requires `NOXTLS_CFG_FEATURE_HASH` |
| Preprocessor macro | `NOXTLS_FEATURE_SHA1` |
| CMake target | `noxtls_hash` |

## Sizes and types

| Item | Value |
|---|---|
| Digest size | `HASH_SHA1_OUT_LEN`, 20 bytes |
| Block size | `SHA1_BLOCK_SIZE_BYTES`, 64 bytes |
| Context type | `noxtls_sha_ctx_t` (shared generic hash context, see [Common hash API](./hash.md)) |

The context is a plain structure that you allocate (stack, static or heap). The library never allocates memory for hashing and keeps no pointer to your data after a call returns. A context is not thread safe: use one context per computation and do not share it between threads without a lock.

`noxtls_sha1_update` and `noxtls_sha1_verify` reject a NULL data pointer even when the length is 0. Pass a valid pointer for an empty message.

## Example

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_sha1.h"

int main(void)
{
    /* SHA-1("abc") */
    static const uint8_t expected[HASH_SHA1_OUT_LEN] = {
        0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a,
        0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
        0x9c, 0xd0, 0xd8, 0x9d
    };
    static const uint8_t msg[] = { 'a', 'b', 'c' };
    noxtls_sha_ctx_t ctx;
    uint8_t digest[HASH_SHA1_OUT_LEN];
    uint32_t i;

    /* Streaming: the message can arrive in any number of pieces. */
    if (noxtls_sha1_init(&ctx, NOXTLS_HASH_SHA1) != NOXTLS_RETURN_SUCCESS ||
        noxtls_sha1_update(&ctx, &msg[0], 1U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_sha1_update(&ctx, &msg[1], 2U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_sha1_finish(&ctx, digest) != NOXTLS_RETURN_SUCCESS) {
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

- Use SHA-1 only where a legacy protocol requires it. Use [SHA-256](./sha256.md) or [SHA-3](./sha3.md) otherwise.
- HMAC-SHA-1 is not affected by the collision attacks, but new designs should still use HMAC-SHA-256. See the [HMAC API](./hmac.md).
- Set `NOXTLS_CFG_FEATURE_SHA1=OFF` to remove the code when you do not need it.

## See also

- [Message digest overview](./mdigest.md)
- [Common hash API](./hash.md)
- [Return codes](./return_codes.md)

## API

### `noxtls_sha1_set_debug`

```c
void noxtls_sha1_set_debug(uint8_t lvl);
```

Set the debug trace level of the SHA-1 module.

The level is one process-wide variable with no locking. A level above 0 prints internal state (padded blocks, chaining values, digests) through noxtls_debug_printf, so it can expose the data being hashed. Leave it at 0 in production builds.

**Parameters:**

- `lvl` (in): 0 disables tracing (default). Any non-zero value enables it.

### `noxtls_sha1_init`

```c
noxtls_return_t noxtls_sha1_init(noxtls_sha_ctx_t * ctx, noxtls_hash_algos_t algo);
```

Start a new SHA-1 computation (FIPS 180-4).

Loads the initial chaining value and clears the block buffer. Call it again to reuse the context for another message.

**Parameters:**

- `ctx` (out): Caller-allocated generic hash context. Previous contents are overwritten. Must not be NULL.
- `algo` (in): Must be NOXTLS_HASH_SHA1.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL. NOXTLS_RETURN_INVALID_ALGORITHM if algo is not NOXTLS_HASH_SHA1.

### `noxtls_sha1_update`

```c
noxtls_return_t noxtls_sha1_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Absorb message bytes into a SHA-1 computation.

May be called any number of times between noxtls_sha1_init and noxtls_sha1_finish. Bytes that do not fill a 64-byte block are buffered in the context.

**Parameters:**

- `ctx` (in, out): Context initialised by noxtls_sha1_init. Must not be NULL.
- `data` (in): Message bytes, len readable bytes. Not retained. Must not be NULL, even when len is 0.
- `len` (in): Number of bytes in data. 0 is allowed.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or data is NULL. Another code if the block function fails.

### `noxtls_sha1_finish`

```c
noxtls_return_t noxtls_sha1_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
```

Pad the message, finish the SHA-1 computation and write the digest.

After this call the context must be initialised again before it is reused. If the final block processing fails, the output buffer and the context are zeroed.

**Parameters:**

- `ctx` (in, out): Context that received the whole message. Must not be NULL.
- `hash` (out): Receives HASH_SHA1_OUT_LEN (20) bytes. Caller-allocated. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL. NOXTLS_RETURN_FAILED or the block function error if the computation fails.

### `noxtls_sha1_verify`

```c
noxtls_return_t noxtls_sha1_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
```

Hash a buffer with SHA-1 in one call and compare the result with an expected digest.

The comparison is constant time (noxtls_ct_equal).

**Parameters:**

- `data` (in): Message bytes, len readable bytes. Must not be NULL, even when len is 0.
- `len` (in): Number of bytes in data.
- `expected` (in): Expected digest, HASH_SHA1_OUT_LEN (20) readable bytes. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_NULL if expected or data is NULL. NOXTLS_RETURN_FAILED if the digests differ.


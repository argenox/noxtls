---
sidebar_position: 24
title: "RIPEMD-160"
description: "RIPEMD-160 C API reference for NoxTLS: functions, parameters and return values."
---

# RIPEMD-160

RIPEMD-160 (ISO/IEC 10118-3) is a 160-bit hash. It is not used by TLS. NoxTLS provides it for applications that need it for interoperability, for example Bitcoin style address hashing and some OpenPGP data.

## Header and build flags

```c
#include "noxtls_ripemd160.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_RIPEMD160` (default `ON`), requires `NOXTLS_CFG_FEATURE_HASH` |
| Preprocessor macro | `NOXTLS_FEATURE_RIPEMD160` |
| CMake target | `noxtls_hash` |

## Sizes and types

| Item | Value |
|---|---|
| Digest size | `HASH_RIPEMD160_OUT_LEN`, 20 bytes |
| Block size | `RIPEMD160_BLOCK_SIZE_BYTES`, 64 bytes |
| Algorithm identifier | `NOXTLS_HASH_RIPEMD160` |
| Context type | `noxtls_sha_ctx_t` (shared generic hash context, see [Common hash API](./hash.md)) |

The context is a plain structure that you allocate (stack, static or heap). The library never allocates memory for hashing and keeps no pointer to your data after a call returns. A context is not thread safe: use one context per computation and do not share it between threads without a lock.

## Example

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_ripemd160.h"

int main(void)
{
    /* RIPEMD-160("abc") */
    static const uint8_t expected[HASH_RIPEMD160_OUT_LEN] = {
        0x8e, 0xb2, 0x08, 0xf7, 0xe0, 0x5d, 0x98, 0x7a,
        0x9b, 0x04, 0x4a, 0x8e, 0x98, 0xc6, 0xb0, 0x87,
        0xf1, 0x5a, 0x0b, 0xfc
    };
    static const uint8_t msg[] = { 'a', 'b', 'c' };
    noxtls_sha_ctx_t ctx;
    uint8_t digest[HASH_RIPEMD160_OUT_LEN];
    uint32_t i;

    /* Streaming: the message can arrive in any number of pieces. */
    if (noxtls_ripemd160_init(&ctx) != NOXTLS_RETURN_SUCCESS ||
        noxtls_ripemd160_update(&ctx, &msg[0], 1U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_ripemd160_update(&ctx, &msg[1], 2U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_ripemd160_finish(&ctx, digest) != NOXTLS_RETURN_SUCCESS) {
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

- A 160-bit digest gives at most 80-bit collision resistance. Use [SHA-256](./sha256.md) or stronger in new designs.
- `noxtls_ripemd160_verify` compares in constant time and wipes its temporary state.
- Set `NOXTLS_CFG_FEATURE_RIPEMD160=OFF` to remove the code when you do not need it.

## See also

- [Message digest overview](./mdigest.md)
- [Common hash API](./hash.md)
- [Return codes](./return_codes.md)

## API

### `noxtls_ripemd160_init`

```c
noxtls_return_t noxtls_ripemd160_init(noxtls_sha_ctx_t * ctx);
```

Start a new RIPEMD-160 computation (ISO/IEC 10118-3).

Sets the context tag to NOXTLS_HASH_RIPEMD160, loads the initial chaining value and clears the block buffer.

**Parameters:**

- `ctx` (out): Caller-allocated generic hash context. Previous contents are overwritten. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_ripemd160_update`

```c
noxtls_return_t noxtls_ripemd160_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Absorb message bytes into a RIPEMD-160 computation.

May be called any number of times between noxtls_ripemd160_init and noxtls_ripemd160_finish. Bytes that do not fill a 64-byte block are buffered in the context.

**Parameters:**

- `ctx` (in, out): Context initialised by noxtls_ripemd160_init. Must not be NULL.
- `data` (in): Message bytes, len readable bytes. Not retained. May be NULL only when len is 0.
- `len` (in): Number of bytes in data. 0 is allowed and does nothing.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero.

### `noxtls_ripemd160_finish`

```c
noxtls_return_t noxtls_ripemd160_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
```

Pad the message, finish the RIPEMD-160 computation and write the digest.

Initialise the context again before reuse.

**Parameters:**

- `ctx` (in, out): Context that received the whole message. Must not be NULL.
- `hash` (out): Receives HASH_RIPEMD160_OUT_LEN (20) bytes. Caller-allocated. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL. NOXTLS_RETURN_FAILED if the internal block processing fails.

### `noxtls_ripemd160_verify`

```c
noxtls_return_t noxtls_ripemd160_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
```

Hash a buffer with RIPEMD-160 in one call and compare the result with an expected digest.

The comparison is constant time (noxtls_ct_equal). The temporary context and digest are zeroed before returning.

**Parameters:**

- `data` (in): Message bytes, len readable bytes. May be NULL only when len is 0.
- `len` (in): Number of bytes in data.
- `expected` (in): Expected digest, HASH_RIPEMD160_OUT_LEN (20) readable bytes. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_FAILED if they differ or on any error.


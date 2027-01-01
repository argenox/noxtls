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

Initialize RIPEMD-160 hashing (ISO/IEC 10118-3).

**Parameters:**

- `ctx`: Context to initialize; uses noxtls_sha_ctx_t. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_ripemd160_update`

```c
noxtls_return_t noxtls_ripemd160_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Feed data into the RIPEMD-160 hash.

**Parameters:**

- `ctx`: Initialized RIPEMD-160 context from noxtls_ripemd160_init.
- `data`: Input data; may be NULL only if len is 0.
- `len`: Number of bytes to hash.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL or data is NULL with len non-zero.

### `noxtls_ripemd160_finish`

```c
noxtls_return_t noxtls_ripemd160_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
```

Finalize RIPEMD-160 and write the 20-byte digest.

**Parameters:**

- `ctx`: Initialized RIPEMD-160 context.
- `hash`: Output buffer; must hold at least HASH_RIPEMD160_OUT_LEN (20) bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx or hash is NULL.

### `noxtls_ripemd160_verify`

```c
noxtls_return_t noxtls_ripemd160_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
```

Compute RIPEMD-160 of data and compare to expected digest.

**Parameters:**

- `data`: Input data to hash; may be NULL only if len is 0.
- `len`: Number of bytes to hash.
- `expected`: Expected 20-byte RIPEMD-160 digest for comparison.

**Returns:** NOXTLS_RETURN_SUCCESS if digest matches, NOXTLS_RETURN_FAILED otherwise or on error.


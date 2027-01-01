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

Set the debug level

**Parameters:**

- `lvl` (in): The debug level.

**Returns:** void

### `noxtls_sha1_init`

```c
noxtls_return_t noxtls_sha1_init(noxtls_sha_ctx_t * ctx, noxtls_hash_algos_t algo);
```

Initialize the SHA1 context

**Parameters:**

- `ctx` (in): The SHA1 context to initialize.
- `algo` (in): The algorithm to use.

**Returns:** The return value.

### `noxtls_sha1_update`

```c
noxtls_return_t noxtls_sha1_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Update the SHA1 context

**Parameters:**

- `ctx` (in): The SHA1 context to update.
- `data` (in): The input data to update.
- `len` (in): The length of the input data.

**Returns:** The return value.

### `noxtls_sha1_finish`

```c
noxtls_return_t noxtls_sha1_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
```

### `noxtls_sha1_verify`

```c
noxtls_return_t noxtls_sha1_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
```

Takes data and verifies it matches a SHA1 Digest

this function must be called

**Parameters:**

- `data` (in): is the data to hash
- `len` (in): is the length of the data
- `expected` (in): is the expected SHA1 digest

**Returns:** NOXTLS_RETURN_SUCCESS on success, noxtls_return_t otherwise


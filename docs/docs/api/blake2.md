---
sidebar_position: 23
title: "BLAKE2"
description: "BLAKE2 C API reference for NoxTLS: functions, parameters and return values."
---

# BLAKE2

BLAKE2 (RFC 7693) is a fast hash family. This module provides the two unkeyed, full-length variants: BLAKE2s-256 for 32-bit targets and BLAKE2b-512 for 64-bit targets. Keyed BLAKE2, salts, personalization and shorter digest lengths are not supported.

## Header and build flags

```c
#include "noxtls_blake2.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_BLAKE2` (default `ON`), requires `NOXTLS_CFG_FEATURE_HASH` |
| Preprocessor macro | `NOXTLS_FEATURE_BLAKE2` |
| CMake target | `noxtls_hash` |

## Sizes and types

| Variant | Init call | Digest | Block size | Identifier |
|---|---|---|---|---|
| BLAKE2s-256 | `noxtls_blake2s_256_init` | `HASH_BLAKE2S_256_OUT_LEN`, 32 bytes | `BLAKE2S_BLOCK_BYTES`, 64 bytes | `NOXTLS_HASH_BLAKE2S_256` |
| BLAKE2b-512 | `noxtls_blake2b_512_init` | `HASH_BLAKE2B_512_OUT_LEN`, 64 bytes | `BLAKE2B_BLOCK_BYTES`, 128 bytes | `NOXTLS_HASH_BLAKE2B_512` |

Both variants use the context type `noxtls_blake2_ctx_t` and share `noxtls_blake2_update` and `noxtls_blake2_finish`. The init call selects the variant. The context is a plain structure that you allocate (stack, static or heap). The library never allocates memory for hashing and keeps no pointer to your data after a call returns. A context is not thread safe: use one context per computation and do not share it between threads without a lock.

## Example

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_blake2.h"

int main(void)
{
    /* BLAKE2s-256("abc") */
    static const uint8_t expected[HASH_BLAKE2S_256_OUT_LEN] = {
        0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2,
        0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb, 0x45, 0x2f,
        0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
        0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82
    };
    static const uint8_t msg[] = { 'a', 'b', 'c' };
    noxtls_blake2_ctx_t ctx;
    uint8_t digest[HASH_BLAKE2S_256_OUT_LEN];
    uint32_t i;

    /* Streaming: the message can arrive in any number of pieces. */
    if (noxtls_blake2s_256_init(&ctx) != NOXTLS_RETURN_SUCCESS ||
        noxtls_blake2_update(&ctx, &msg[0], 1U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_blake2_update(&ctx, &msg[1], 2U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_blake2_finish(&ctx, digest) != NOXTLS_RETURN_SUCCESS) {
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

- This module is unkeyed. To authenticate data with a key, use [HMAC](./hmac.md) with a SHA-2 digest.
- BLAKE2 is not used by TLS or X.509 in NoxTLS. Use it for application data such as file integrity or content addressing.
- There is no one-shot verify helper. Compare digests of secret data with `noxtls_ct_equal` from `noxtls_ct.h`, not `memcmp`.

## See also

- [Message digest overview](./mdigest.md)
- [Common hash API](./hash.md)
- [Return codes](./return_codes.md)

## API

### `noxtls_blake2s_256_init`

```c
noxtls_return_t noxtls_blake2s_256_init(noxtls_blake2_ctx_t * ctx);
```

Initialize BLAKE2s for a 256-bit (32-byte) digest (RFC 7693).

**Parameters:**

- `ctx`: Context to initialize; must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_blake2b_512_init`

```c
noxtls_return_t noxtls_blake2b_512_init(noxtls_blake2_ctx_t * ctx);
```

Initialize BLAKE2b for a 512-bit (64-byte) digest (RFC 7693).

**Parameters:**

- `ctx`: Context to initialize; must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_blake2s_init`

```c
noxtls_return_t noxtls_blake2s_init(noxtls_blake2_ctx_t * ctx, uint32_t outlen, const uint8_t * key, uint32_t key_len);
```

Initialize BLAKE2s with a chosen digest length and optional key (RFC 7693).

**Parameters:**

- `ctx`: Context to initialize.
- `outlen`: Digest length, 1..32 bytes. noxtls_blake2_finish() writes exactly this many.
- `key`: MAC key, or NULL for unkeyed hashing.
- `key_len`: Key length, 0..32 bytes.

**Returns:** SUCCESS, NULL or INVALID_PARAM.

### `noxtls_blake2b_init`

```c
noxtls_return_t noxtls_blake2b_init(noxtls_blake2_ctx_t * ctx, uint32_t outlen, const uint8_t * key, uint32_t key_len);
```

Initialize BLAKE2b with a chosen digest length and optional key (RFC 7693). As noxtls_blake2s_init(), with outlen 1..64 and key_len 0..64.

### `noxtls_blake2_self_test`

```c
noxtls_return_t noxtls_blake2_self_test(void);
```

Known-answer test (keyed BLAKE2s-128 of "abc").

### `noxtls_blake2_update`

```c
noxtls_return_t noxtls_blake2_update(noxtls_blake2_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Feed data into the BLAKE2 (BLAKE2s or BLAKE2b) hash.

**Parameters:**

- `ctx`: Initialized BLAKE2 context from noxtls_blake2s_256_init or noxtls_blake2b_512_init.
- `data`: Input data; may be NULL only if len is 0.
- `len`: Number of bytes to hash.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL or data is NULL with len non-zero.

### `noxtls_blake2_finish`

```c
noxtls_return_t noxtls_blake2_finish(noxtls_blake2_ctx_t * ctx, uint8_t * hash);
```

Finalize BLAKE2 and write the digest.

**Parameters:**

- `ctx`: Initialized BLAKE2 context (from noxtls_blake2s_256_init or noxtls_blake2b_512_init).
- `hash`: Output buffer; must hold at least 32 bytes for BLAKE2s-256 or 64 bytes for BLAKE2b-512.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx or hash is NULL.

### `noxtls_blake2_clone`

```c
noxtls_return_t noxtls_blake2_clone(noxtls_blake2_ctx_t * dst, const noxtls_blake2_ctx_t * src);
```

Copy a BLAKE2 context, including absorbed data.


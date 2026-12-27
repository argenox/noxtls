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

Start a new BLAKE2s-256 computation (RFC 7693, unkeyed, 32-byte digest).

**Parameters:**

- `ctx` (out): Caller-allocated BLAKE2 context. Previous contents are overwritten. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_blake2b_512_init`

```c
noxtls_return_t noxtls_blake2b_512_init(noxtls_blake2_ctx_t * ctx);
```

Start a new BLAKE2b-512 computation (RFC 7693, unkeyed, 64-byte digest).

**Parameters:**

- `ctx` (out): Caller-allocated BLAKE2 context. Previous contents are overwritten. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_blake2_update`

```c
noxtls_return_t noxtls_blake2_update(noxtls_blake2_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Absorb message bytes into a BLAKE2s or BLAKE2b computation.

May be called any number of times between init and noxtls_blake2_finish. The last block is always kept in the context until finish, as RFC 7693 requires.

**Parameters:**

- `ctx` (in, out): Context initialised by noxtls_blake2s_256_init or noxtls_blake2b_512_init. Must not be NULL.
- `data` (in): Message bytes, len readable bytes. Not retained. May be NULL only when len is 0.
- `len` (in): Number of bytes in data. 0 is allowed and does nothing.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero. NOXTLS_RETURN_INVALID_PARAM if the context is corrupt or was not initialised.

### `noxtls_blake2_finish`

```c
noxtls_return_t noxtls_blake2_finish(noxtls_blake2_ctx_t * ctx, uint8_t * hash);
```

Finish a BLAKE2 computation and write the digest.

Initialise the context again before reuse.

**Parameters:**

- `ctx` (in, out): Context that received the whole message. Must not be NULL.
- `hash` (out): Receives HASH_BLAKE2S_256_OUT_LEN (32) bytes for BLAKE2s-256 or HASH_BLAKE2B_512_OUT_LEN (64) bytes for BLAKE2b-512. Caller-allocated. Must not be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL. NOXTLS_RETURN_INVALID_PARAM if the context is corrupt or was not initialised.


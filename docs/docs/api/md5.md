---
sidebar_position: 18
title: "MD5"
description: "MD5 C API reference for NoxTLS: functions, parameters and return values."
---

# MD5

:::warning

MD5 is broken for collision resistance. Practical collision and chosen-prefix attacks exist, so do not use it for signatures, certificates or any new design. NoxTLS keeps it for legacy interoperability, for example the TLS 1.0 and 1.1 PRF and old file checksums.

:::

MD5 (RFC 1321) is a 128-bit hash that processes the message in 512-bit blocks.

## Header and build flags

```c
#include "noxtls_md5.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_MD5` (default `ON`), requires `NOXTLS_CFG_FEATURE_HASH` |
| Preprocessor macro | `NOXTLS_FEATURE_MD5` |
| CMake target | `noxtls_hash` |

## Sizes and types

| Item | Value |
|---|---|
| Digest size | `HASH_MD5_OUT_LEN`, 16 bytes |
| Block size | `MD5_BLOCK_SIZE_BYTES`, 64 bytes |
| Context type | `noxtls_sha_ctx_t` (shared generic hash context, see [Common hash API](./hash.md)) |

The context is a plain structure that you allocate (stack, static or heap). The library never allocates memory for hashing and keeps no pointer to your data after a call returns. A context is not thread safe: use one context per computation and do not share it between threads without a lock.

## Example

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_md5.h"

int main(void)
{
    /* MD5("abc") */
    static const uint8_t expected[HASH_MD5_OUT_LEN] = {
        0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
        0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72
    };
    static const uint8_t msg[] = { 'a', 'b', 'c' };
    noxtls_sha_ctx_t ctx;
    uint8_t digest[HASH_MD5_OUT_LEN];
    uint32_t i;

    /* Streaming: the message can arrive in any number of pieces. */
    if (noxtls_md5_init(&ctx) != NOXTLS_RETURN_SUCCESS ||
        noxtls_md5_update(&ctx, &msg[0], 1U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_md5_update(&ctx, &msg[1], 2U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_md5_finish(&ctx, digest) != NOXTLS_RETURN_SUCCESS) {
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

- Use MD5 only where a legacy protocol or file format requires it. Use [SHA-256](./sha256.md) or [SHA-3](./sha3.md) otherwise.
- HMAC-MD5 is available through the [HMAC API](./hmac.md) for the TLS 1.0 and 1.1 PRF only.
- Set `NOXTLS_CFG_FEATURE_MD5=OFF` to remove the code when you do not need it.

## See also

- [Message digest overview](./mdigest.md)
- [Common hash API](./hash.md)
- [Return codes](./return_codes.md)

## API

### `noxtls_md5_init`

```c
noxtls_return_t noxtls_md5_init(noxtls_sha_ctx_t * ctx);
```

Initialize the MD5 context for incremental hashing (RFC 1321).

**Parameters:**

- `ctx` (in, out): Context to reset; must not be NULL.

**Returns:**

- NOXTLS_RETURN_SUCCESS on success.
- NOXTLS_RETURN_NULL if ctx is NULL.

### `noxtls_md5_update`

```c
noxtls_return_t noxtls_md5_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Feed noxtls_message bytes into the MD5 context (RFC 1321).

May be called any number of times with arbitrary lengths. Bytes are processed in order: a pending partial block is completed first, then whole blocks are compressed directly from data, and the remainder is buffered for the next update or finish.

**Parameters:**

- `ctx` (in, out): MD5 context; must not be NULL.
- `data` (in): Message bytes; must point to at least len bytes when len &gt; 0.
- `len` (in): Number of bytes from input to absorb.

**Returns:**

- NOXTLS_RETURN_SUCCESS on success.
- NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero.
- Any error code propagated from noxtls_md5_round() if compression fails.

### `noxtls_md5_finish`

```c
noxtls_return_t noxtls_md5_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
```

Finalize MD5: pad the noxtls_message, append bit length, and write the digest.

Call after noxtls_md5_init() and one or more noxtls_md5_update() calls. hash must hold at least HASH_MD5_OUT_LEN (16) bytes.

**Parameters:**

- `ctx` (in, out): MD5 context; must not be NULL.
- `hash` (out): Output buffer for the 128-bit MD5 digest (16 bytes, little-endian per word).

**Returns:**

- NOXTLS_RETURN_SUCCESS when the digest was produced successfully.
- NOXTLS_RETURN_NULL if an internal compression step receives a NULL context.
- NOXTLS_RETURN_FAILED if finalization could not complete (see implementation).

### `noxtls_md5_verify`

```c
noxtls_return_t noxtls_md5_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
```

Hash data and compare the result to an expected MD5 digest.

**Parameters:**

- `data` (in): Message to hash; must point to at least len bytes when len &gt; 0.
- `len` (in): Length of data in bytes.
- `expected` (in): Expected digest; must point to at least HASH_MD5_OUT_LEN (16) bytes.

**Returns:**

- NOXTLS_RETURN_SUCCESS if the computed digest equals expected.
- NOXTLS_RETURN_FAILED if the digests differ or hashing did not succeed.

### `noxtls_md5_set_debug`

```c
void noxtls_md5_set_debug(uint8_t lvl);
```

Set the MD5 module debug verbosity (internal tracing).

**Parameters:**

- `lvl` (in): Debug level; higher values enable more noxtls_debug_printf output.

**Returns:** None (void).


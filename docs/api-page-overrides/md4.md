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

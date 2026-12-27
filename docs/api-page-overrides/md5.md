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

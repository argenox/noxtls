---
sidebar_position: 16
title: "Message digest"
description: "Message digest API reference index for NoxTLS."
---

# Message digest

SHA, MD5, SHA-3, BLAKE2, etc.

The message digest module (`noxtls-lib/mdigest`, CMake target `noxtls_hash`) contains the hash functions used by TLS, X.509, HMAC, HKDF and the signature algorithms, plus a few legacy and application hashes. Every hash has the same streaming shape: init, update any number of times, finish. No function allocates memory.

## Choosing a hash

| Algorithm | Digest (bytes) | Default | Use |
|---|---|---|---|
| [SHA-256, SHA-224](./sha256.md) | 32, 28 | on | Default choice. TLS 1.2 and 1.3, certificates, HMAC, HKDF |
| [SHA-384, SHA-512, SHA-512/224, SHA-512/256](./sha512.md) | 48, 64, 28, 32 | on | Higher security level, `TLS_AES_256_GCM_SHA384`, CNSA 2.0, Ed25519 |
| [SHA3-224, 256, 384, 512 and SHAKE128, SHAKE256](./sha3.md) | 28 to 64, or any length | on | FIPS 202 hashing and XOF. Used by Ed448 and the post-quantum algorithms |
| [BLAKE2s-256, BLAKE2b-512](./blake2.md) | 32, 64 | on | Fast application hashing. Not used by TLS |
| [RIPEMD-160](./ripemd160.md) | 20 | on | Interoperability only |
| [SHA-1](./sha1.md) | 20 | on | Legacy only. Collision resistance is broken |
| [MD5](./md5.md) | 16 | on | Legacy only. Collision resistance is broken |
| [MD4](./md4.md) | 16 | off | Legacy only. Broken |

Each algorithm has a CMake option named `NOXTLS_CFG_FEATURE_` followed by the algorithm (for example `NOXTLS_CFG_FEATURE_SHA3`), and all of them require `NOXTLS_CFG_FEATURE_HASH`. Turn off the algorithms you do not use to save flash. See the [configuration guide](../configuration-guide.md).

## Two ways to call

- Per-algorithm functions, for example `noxtls_sha256_init`, `noxtls_sha256_update`, `noxtls_sha256_finish`. Use these when the algorithm is fixed at compile time.
- The [common hash API](./hash.md): `noxtls_sha_init`, `noxtls_sha_update`, `noxtls_sha_finish` with a `noxtls_hash_algos_t` identifier such as `NOXTLS_HASH_SHA_256`. Use it when the algorithm is selected at run time.

MD4, MD5, SHA-1, SHA-224, SHA-256 and RIPEMD-160 take the generic context `noxtls_sha_ctx_t`. The SHA-512 family, SHA-3 and BLAKE2 per-algorithm functions take their own context types (`noxtls_sha512_ctx_t`, `noxtls_sha3_ctx_t`, `noxtls_blake2_ctx_t`).

## Example

The program hashes `"abc"` with five algorithms through the common hash API.

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_sha.h"

int main(void)
{
    static const struct {
        const char *name;
        noxtls_hash_algos_t algo;
        uint32_t digest_len;
    } algos[] = {
        { "SHA-256    ", NOXTLS_HASH_SHA_256, 32U },
        { "SHA-384    ", NOXTLS_HASH_SHA_384, 48U },
        { "SHA-512    ", NOXTLS_HASH_SHA_512, 64U },
        { "SHA3-256   ", NOXTLS_HASH_SHA3_256, 32U },
        { "BLAKE2s-256", NOXTLS_HASH_BLAKE2S_256, 32U },
    };
    static const uint8_t msg[] = { 'a', 'b', 'c' };
    uint32_t a;

    for (a = 0U; a < (uint32_t)(sizeof(algos) / sizeof(algos[0])); a++) {
        noxtls_sha_ctx_t ctx;
        uint8_t digest[64];
        uint32_t i;

        if (noxtls_sha_init(&ctx, algos[a].algo) != NOXTLS_RETURN_SUCCESS ||
            noxtls_sha_update(&ctx, msg, (uint32_t)sizeof(msg)) != NOXTLS_RETURN_SUCCESS ||
            noxtls_sha_finish(&ctx, digest) != NOXTLS_RETURN_SUCCESS) {
            printf("%s failed\n", algos[a].name);
            return 1;
        }
        printf("%s ", algos[a].name);
        for (i = 0U; i < algos[a].digest_len; i++) {
            printf("%02x", digest[i]);
        }
        printf("\n");
    }
    printf("ok\n");
    return 0;
}
```

## Related modules

- [HMAC](./hmac.md): keyed message authentication over MD5, SHA-1, SHA-256, SHA-384 and SHA-512.
- [Key derivation](./kdf.md): HKDF and PBKDF2.
- [DRBG](./drbg.md): random number generation.

## Pages

- [**MD4**](/docs/api/md4): API for MD4
- [**MD5**](/docs/api/md5): API for MD5
- [**SHA-1**](/docs/api/sha1): API for SHA-1
- [**SHA-256**](/docs/api/sha256): API for SHA-256
- [**SHA-512**](/docs/api/sha512): API for SHA-512
- [**SHA-3**](/docs/api/sha3): API for SHA-3
- [**BLAKE2**](/docs/api/blake2): API for BLAKE2
- [**RIPEMD-160**](/docs/api/ripemd160): API for RIPEMD-160
- [**Common hash API**](/docs/api/hash): API for Common hash API

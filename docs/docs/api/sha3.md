---
sidebar_position: 22
title: "SHA-3"
description: "SHA-3 C API reference for NoxTLS: functions, parameters and return values."
---

# SHA-3

SHA-3 (FIPS 202) is the Keccak sponge family. This module provides the four fixed-length hashes SHA3-224, SHA3-256, SHA3-384 and SHA3-512, and the two extendable-output functions (XOFs) SHAKE128 and SHAKE256. Ed448, ML-KEM, ML-DSA and SLH-DSA use SHAKE internally.

## Header and build flags

```c
#include "noxtls_sha3.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_SHA3` (default `ON`), requires `NOXTLS_CFG_FEATURE_HASH` |
| Preprocessor macro | `NOXTLS_FEATURE_SHA3` |
| CMake target | `noxtls_hash` |

## Sizes and types

| Function | Init call | Output length | Rate (block) |
|---|---|---|---|
| SHA3-224 | `noxtls_sha3_224_init` | `HASH_SHA3_224_OUT_LEN`, 28 bytes | 144 bytes |
| SHA3-256 | `noxtls_sha3_256_init` | `HASH_SHA3_256_OUT_LEN`, 32 bytes | 136 bytes |
| SHA3-384 | `noxtls_sha3_384_init` | `HASH_SHA3_384_OUT_LEN`, 48 bytes | 104 bytes |
| SHA3-512 | `noxtls_sha3_512_init` | `HASH_SHA3_512_OUT_LEN`, 64 bytes | 72 bytes |
| SHAKE128 | `noxtls_shake128_init` | any length | 168 bytes |
| SHAKE256 | `noxtls_shake256_init` | any length | 136 bytes |

All six functions use the context type `noxtls_sha3_ctx_t`, which holds the 200-byte Keccak state and a few counters. The context is a plain structure that you allocate (stack, static or heap). The library never allocates memory for hashing and keeps no pointer to your data after a call returns. A context is not thread safe: use one context per computation and do not share it between threads without a lock.

The algorithm identifiers for the fixed-length functions are `NOXTLS_HASH_SHA3_224`, `NOXTLS_HASH_SHA3_256`, `NOXTLS_HASH_SHA3_384` and `NOXTLS_HASH_SHA3_512` (type `noxtls_hash_algos_t`). SHAKE has no identifier and is not reachable through the [common hash API](./hash.md).

## Call order

Fixed-length SHA-3:

1. Call one of the `noxtls_sha3_NNN_init` functions.
2. Call `noxtls_sha3_update` any number of times.
3. Call `noxtls_sha3_finish` once. The context is then finished. Call init again to reuse it.

SHAKE128 and SHAKE256:

1. Call `noxtls_shake128_init` or `noxtls_shake256_init`.
2. Call the matching `update` function any number of times.
3. Call the matching `final` function once. It ends the absorb phase.
4. Call the matching `squeeze` function as many times as you need. Each call continues the output stream where the previous call stopped.

Calling `update` after `final`, or `squeeze` before `final`, returns `NOXTLS_RETURN_FAILED`. Do not mix SHAKE128 and SHAKE256 calls on one context.

## Example

The program hashes `"abc"` with SHA3-256, then reads 32 bytes of SHAKE128 output in two 16-byte calls.

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_sha3.h"

static void print_hex(const char *label, const uint8_t *p, uint32_t n)
{
    uint32_t i;
    printf("%s", label);
    for (i = 0U; i < n; i++) {
        printf("%02x", p[i]);
    }
    printf("\n");
}

int main(void)
{
    /* SHA3-256("abc") */
    static const uint8_t expected_sha3[HASH_SHA3_256_OUT_LEN] = {
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2,
        0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
        0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b,
        0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32
    };
    /* First 32 bytes of SHAKE128("abc") */
    static const uint8_t expected_shake[32] = {
        0x58, 0x81, 0x09, 0x2d, 0xd8, 0x18, 0xbf, 0x5c,
        0xf8, 0xa3, 0xdd, 0xb7, 0x93, 0xfb, 0xcb, 0xa7,
        0x40, 0x97, 0xd5, 0xc5, 0x26, 0xa6, 0xd3, 0x5f,
        0x97, 0xb8, 0x33, 0x51, 0x94, 0x0f, 0x2c, 0xc8
    };
    static const uint8_t msg[] = { 'a', 'b', 'c' };
    noxtls_sha3_ctx_t ctx;
    uint8_t digest[HASH_SHA3_256_OUT_LEN];
    uint8_t xof[32];

    /* Fixed-length SHA-3: init, update, finish. */
    if (noxtls_sha3_256_init(&ctx) != NOXTLS_RETURN_SUCCESS ||
        noxtls_sha3_update(&ctx, msg, (uint32_t)sizeof(msg)) != NOXTLS_RETURN_SUCCESS ||
        noxtls_sha3_finish(&ctx, digest) != NOXTLS_RETURN_SUCCESS) {
        printf("SHA3-256 failed\n");
        return 1;
    }
    print_hex("SHA3-256: ", digest, (uint32_t)sizeof(digest));

    /* SHAKE: init, update, final, then squeeze as many times as needed.
     * Two 16-byte reads return the same bytes as one 32-byte read. */
    if (noxtls_shake128_init(&ctx) != NOXTLS_RETURN_SUCCESS ||
        noxtls_shake128_update(&ctx, msg, (uint32_t)sizeof(msg)) != NOXTLS_RETURN_SUCCESS ||
        noxtls_shake128_final(&ctx) != NOXTLS_RETURN_SUCCESS ||
        noxtls_shake128_squeeze(&ctx, &xof[0], 16U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_shake128_squeeze(&ctx, &xof[16], 16U) != NOXTLS_RETURN_SUCCESS) {
        printf("SHAKE128 failed\n");
        return 1;
    }
    print_hex("SHAKE128: ", xof, (uint32_t)sizeof(xof));

    if (memcmp(digest, expected_sha3, sizeof(digest)) != 0 ||
        memcmp(xof, expected_shake, sizeof(xof)) != 0) {
        printf("mismatch\n");
        return 1;
    }
    printf("ok\n");
    return 0;
}
```

## Security notes

- SHAKE128 provides at most 128-bit security and SHAKE256 at most 256-bit security, whatever the output length. Read at least twice the target security level in bits (32 bytes for 128-bit collision resistance).
- A plain hash is not a MAC. The [HMAC API](./hmac.md) does not accept SHA-3 digests, and NoxTLS has no KMAC.
- `noxtls_sha3_verify` compares in constant time and wipes its temporary state.
- `noxtls_sha3_set_debug` prints internal state. Do not enable it in production.

## See also

- [SHA-256](./sha256.md) and [SHA-512](./sha512.md)
- [Common hash API](./hash.md)
- [Return codes](./return_codes.md)

## API

### `noxtls_sha3_224_init`

```c
noxtls_return_t noxtls_sha3_224_init(noxtls_sha3_ctx_t * ctx);
```

Initialize SHA3-224

**Parameters:**

- `ctx`: SHA-3 context

**Returns:** noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL

### `noxtls_sha3_256_init`

```c
noxtls_return_t noxtls_sha3_256_init(noxtls_sha3_ctx_t * ctx);
```

Initialize SHA3-256

**Parameters:**

- `ctx`: SHA-3 context

**Returns:** noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL

### `noxtls_sha3_384_init`

```c
noxtls_return_t noxtls_sha3_384_init(noxtls_sha3_ctx_t * ctx);
```

Initialize SHA3-384

**Parameters:**

- `ctx`: SHA-3 context

**Returns:** noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL

### `noxtls_sha3_512_init`

```c
noxtls_return_t noxtls_sha3_512_init(noxtls_sha3_ctx_t * ctx);
```

Initialize SHA3-512

**Parameters:**

- `ctx`: SHA-3 context

**Returns:** noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL

### `noxtls_sha3_update`

```c
noxtls_return_t noxtls_sha3_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Update SHA-3 with new data

**Parameters:**

- `ctx`: SHA-3 context
- `data`: Data to update SHA-3 with
- `len`: Length of data to update SHA-3 with

**Returns:** noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL, NOXTLS_RETURN_FAILED if SHA-3 is finalized

### `noxtls_sha3_finish`

```c
noxtls_return_t noxtls_sha3_finish(noxtls_sha3_ctx_t * ctx, uint8_t * hash);
```

Finalize SHA-3 and produce hash Padding is pad10*1 with the domain separation suffix: the suffix (0x06, i.e. bits 01 followed by the first pad bit) is XORed at the current position and 0x80 into the last byte of the rate block.

**Parameters:**

- `ctx`: SHA-3 context
- `hash`: Hash to produce

**Returns:** noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL, NOXTLS_RETURN_FAILED if SHA-3 is finalized

### `noxtls_shake128_init`

```c
noxtls_return_t noxtls_shake128_init(noxtls_sha3_ctx_t * ctx);
```

Initialize SHAKE128

**Parameters:**

- `ctx`: The SHAKE128 context

**Returns:** The return value

### `noxtls_shake128_update`

```c
noxtls_return_t noxtls_shake128_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Update SHAKE128

**Parameters:**

- `ctx`: The SHAKE128 context
- `data`: The input data
- `len`: The length of the input data

**Returns:** The return value

### `noxtls_shake128_final`

```c
noxtls_return_t noxtls_shake128_final(noxtls_sha3_ctx_t * ctx);
```

Finalize SHAKE128

**Parameters:**

- `ctx`: The SHAKE128 context

**Returns:** The return value

### `noxtls_shake128_squeeze`

```c
noxtls_return_t noxtls_shake128_squeeze(noxtls_sha3_ctx_t * ctx, uint8_t * out, uint32_t out_len);
```

Squeeze SHAKE128

**Parameters:**

- `ctx`: The SHAKE128 context
- `out`: The output data
- `out_len`: The length of the output data

**Returns:** The return value

### `noxtls_shake256_init`

```c
noxtls_return_t noxtls_shake256_init(noxtls_sha3_ctx_t * ctx);
```

Initialize SHAKE256

**Parameters:**

- `ctx`: The SHAKE256 context

**Returns:** The return value

### `noxtls_shake256_update`

```c
noxtls_return_t noxtls_shake256_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
```

Update SHAKE256

**Parameters:**

- `ctx`: The SHAKE256 context
- `data`: The input data
- `len`: The length of the input data

**Returns:** The return value

### `noxtls_shake256_final`

```c
noxtls_return_t noxtls_shake256_final(noxtls_sha3_ctx_t * ctx);
```

Finalize SHAKE256

**Parameters:**

- `ctx`: The SHAKE256 context

**Returns:** The return value

### `noxtls_shake256_squeeze`

```c
noxtls_return_t noxtls_shake256_squeeze(noxtls_sha3_ctx_t * ctx, uint8_t * out, uint32_t out_len);
```

Squeeze SHAKE256

**Parameters:**

- `ctx`: The SHAKE256 context
- `out`: The output data
- `out_len`: The length of the output data

**Returns:** The return value

### `noxtls_sha3_verify`

```c
noxtls_return_t noxtls_sha3_verify(const uint8_t * data, uint32_t len, const uint8_t * expected, noxtls_hash_algos_t algo);
```

### `noxtls_sha3_set_debug`

```c
void noxtls_sha3_set_debug(uint8_t lvl);
```

Sets Module Debug level

**Parameters:**

- `lvl`: Debug level

### `noxtls_sha3_clone`

```c
noxtls_return_t noxtls_sha3_clone(noxtls_sha3_ctx_t * dst, const noxtls_sha3_ctx_t * src);
```

Copy a SHA-3 or SHAKE context, including absorbed data.

### `noxtls_sha3_blocks_accel_port`

```c
noxtls_return_t noxtls_sha3_blocks_accel_port(noxtls_sha3_ctx_t * ctx, const uint8_t * input, uint32_t block_count);
```

Optional platform hook: absorb whole rate blocks in hardware.

### `noxtls_keccak_permute_accel_port`

```c
noxtls_return_t noxtls_keccak_permute_accel_port(uint64_t state[SHA3_STATE_LANES]);
```

Optional platform hook: run one Keccak-f[1600] permutation in hardware.


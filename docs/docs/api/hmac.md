---
title: HMAC
description: "HMAC (RFC 2104) C API in NoxTLS: streaming and one-shot message authentication over MD5, SHA-1, SHA-256, SHA-384 and SHA-512."
keywords:
  - noxtls
  - hmac
  - rfc 2104
  - message authentication
---

# HMAC

HMAC (RFC 2104) computes a message authentication code from a secret key and a hash function. NoxTLS uses it for the TLS PRF, HKDF, PBKDF2 and TLS 1.3 Finished messages, and exposes the same implementation to applications.

The API has two forms:

- One-shot: `noxtls_hmac_compute` authenticates one buffer in a single call.
- Streaming: `noxtls_hmac_init`, `noxtls_hmac_update`, `noxtls_hmac_final`, with `noxtls_hmac_reset` to start another message under the same key and `noxtls_hmac_free` to wipe the context.

## Header and build flags

```c
#include "noxtls_hmac.h"
```

| Item | Value |
|---|---|
| Source | `noxtls-lib/mac/noxtls_hmac.h`, `noxtls-lib/mac/noxtls_hmac.c` |
| CMake option | `NOXTLS_CFG_FEATURE_HMAC` (default: follows `NOXTLS_CFG_FEATURE_HASH`, which is `ON`) |
| Preprocessor macro | `NOXTLS_FEATURE_HMAC` |
| CMake target | `noxtls_mac` (links `noxtls_hash` and `noxtls_common`) |

A digest is available to HMAC only when its own option is enabled, for example `NOXTLS_CFG_FEATURE_SHA384` for HMAC-SHA-384.

## Types and constants

### Supported digests

| `hash_algo` | MAC length (bytes) | Hash block size (bytes) |
|---|---|---|
| `NOXTLS_HASH_SHA_256` | 32 | 64 |
| `NOXTLS_HASH_SHA_384` | 48 | 128 |
| `NOXTLS_HASH_SHA_512` | 64 | 128 |
| `NOXTLS_HASH_SHA1` | 20 | 64 |
| `NOXTLS_HASH_MD5` | 16 | 64 |

HMAC-MD5 exists for the TLS 1.0 and 1.1 PRF. Do not use it in new designs. Any other `noxtls_hash_algos_t` value (SHA-224, SHA-3, BLAKE2 and so on) returns `NOXTLS_RETURN_INVALID_ALGORITHM`. One of the five digests above that is disabled in the build returns `NOXTLS_RETURN_NOT_SUPPORTED`.

A MAC buffer of 64 bytes fits every digest.

### `noxtls_hmac_context_t`

The streaming context. You allocate it (stack, static or heap). The library does not allocate memory and keeps no pointer to the key or the message.

- `noxtls_hmac_init` hashes the key into two chaining values (inner and outer pad) and stores only those. The key bytes are not stored.
- The context holds key-derived secrets until `noxtls_hmac_free` wipes it.
- Fields are private. Do not read or modify them.
- The size depends on the enabled hashes. It is 352 bytes on a 64-bit host with the default options. Use `sizeof(noxtls_hmac_context_t)`.
- A context is not thread safe. Different contexts are independent, so separate threads can compute MACs at the same time with one context each.

`hmac_context_t` is a backward-compatible alias of `noxtls_hmac_context_t`.

### State machine

| State | Entered by | Calls that succeed |
|---|---|---|
| Unkeyed | zeroed memory, `noxtls_hmac_free`, a failed `noxtls_hmac_init` | `noxtls_hmac_init`, `noxtls_hmac_free` |
| Accepting data | `noxtls_hmac_init`, `noxtls_hmac_reset` | `noxtls_hmac_update`, `noxtls_hmac_final`, `noxtls_hmac_reset`, `noxtls_hmac_free` |
| MAC produced | `noxtls_hmac_final` | `noxtls_hmac_reset`, `noxtls_hmac_init`, `noxtls_hmac_free` |

## Example

The program checks RFC 4231 test case 2 with the streaming API, then reuses the keyed context for a second message.

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_hmac.h"

int main(void)
{
    /* RFC 4231 test case 2: HMAC-SHA-256, key "Jefe". */
    static const uint8_t key[] = { 'J', 'e', 'f', 'e' };
    static const char part1[] = "what do ya want ";
    static const char part2[] = "for nothing?";
    static const uint8_t expected[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
    };
    noxtls_hmac_context_t ctx;
    uint8_t mac[64]; /* large enough for HMAC-SHA-512 */
    uint32_t mac_len = (uint32_t)sizeof(mac);
    noxtls_return_t rc;

    rc = noxtls_hmac_init(&ctx, NOXTLS_HASH_SHA_256, key, (uint32_t)sizeof(key));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_update(&ctx, (const uint8_t *)part1, (uint32_t)strlen(part1));
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_update(&ctx, (const uint8_t *)part2, (uint32_t)strlen(part2));
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_final(&ctx, mac, &mac_len);
    }
    if (rc != NOXTLS_RETURN_SUCCESS || mac_len != 32U || memcmp(mac, expected, 32U) != 0) {
        (void)noxtls_hmac_free(&ctx);
        printf("HMAC failed\n");
        return 1;
    }

    /* Same key, next message: reset instead of keying again. */
    mac_len = (uint32_t)sizeof(mac);
    rc = noxtls_hmac_reset(&ctx);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_update(&ctx, (const uint8_t *)part1, (uint32_t)strlen(part1));
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_final(&ctx, mac, &mac_len);
    }

    /* Wipe the key-derived state when the key is no longer needed. */
    (void)noxtls_hmac_free(&ctx);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        printf("HMAC reset failed\n");
        return 1;
    }
    printf("ok\n");
    return 0;
}
```

To authenticate a single buffer, the one-shot form is shorter. This fragment assumes `key`, `msg` and their lengths are defined:

```c
uint8_t mac[32];
uint32_t mac_len = (uint32_t)sizeof(mac);

if (noxtls_hmac_compute(NOXTLS_HASH_SHA_256, key, key_len, msg, msg_len,
                        mac, &mac_len) != NOXTLS_RETURN_SUCCESS) {
    /* handle the error */
}
```

To check a received MAC, compute the expected value and compare with `noxtls_ct_equal` from `noxtls_ct.h`. It returns non-zero when the buffers are equal and runs in constant time.

## Functions

### `noxtls_hmac_init`

```c
noxtls_return_t noxtls_hmac_init(noxtls_hmac_context_t *ctx, noxtls_hash_algos_t hash_algo, const uint8_t *key, uint32_t key_len);
```

Keys the context and starts the first MAC. The context is cleared first, so a failed init is still safe to pass to `noxtls_hmac_free`. A key longer than the hash block size is hashed first, as RFC 2104 specifies.

**Parameters:**

- `ctx` (out): caller-allocated context. Previous contents are overwritten. Must not be NULL.
- `hash_algo` (in): one of the five supported digests.
- `key` (in): key bytes, `key_len` readable bytes. Not retained. Must not be NULL, even when `key_len` is 0.
- `key_len` (in): key length in bytes. Any length is accepted. Use at least the MAC length.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if `ctx` or `key` is NULL.
- `NOXTLS_RETURN_NOT_SUPPORTED` if `hash_algo` is an HMAC digest that is disabled in the build.
- `NOXTLS_RETURN_INVALID_ALGORITHM` for any other `hash_algo`.
- The error of the underlying hash otherwise. The context is zeroed.

### `noxtls_hmac_update`

```c
noxtls_return_t noxtls_hmac_update(noxtls_hmac_context_t *ctx, const uint8_t *data, uint32_t data_len);
```

Absorbs message bytes. Call it any number of times between `noxtls_hmac_init` or `noxtls_hmac_reset` and `noxtls_hmac_final`.

**Parameters:**

- `ctx` (in, out): keyed context in the accepting-data state. Must not be NULL.
- `data` (in): message bytes, `data_len` readable bytes. Not retained. Must not be NULL, even when `data_len` is 0.
- `data_len` (in): number of bytes in `data`.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if `ctx` or `data` is NULL.
- `NOXTLS_RETURN_FAILED` if the context is not keyed or the MAC was already produced.
- The error of the underlying hash otherwise.

### `noxtls_hmac_final`

```c
noxtls_return_t noxtls_hmac_final(noxtls_hmac_context_t *ctx, uint8_t *mac, uint32_t *mac_len);
```

Produces the MAC. Afterwards `noxtls_hmac_update` and `noxtls_hmac_final` fail until you call `noxtls_hmac_reset`.

**Parameters:**

- `ctx` (in, out): keyed context in the accepting-data state. Must not be NULL.
- `mac` (out): receives the full-length MAC. Caller-allocated. Must not be NULL. Truncate the result yourself if your protocol uses a shorter tag.
- `mac_len` (in, out): on entry, the size of `mac` in bytes. On success, the number of bytes written. Must not be NULL.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if a pointer is NULL.
- `NOXTLS_RETURN_FAILED` if `*mac_len` is smaller than the MAC length. `*mac_len` is set to the required size and the context is unchanged, so you can call again with a larger buffer.
- `NOXTLS_RETURN_FAILED` if the context is not keyed or the MAC was already produced.
- The error of the underlying hash otherwise. The output and the context are zeroed.

### `noxtls_hmac_reset`

```c
noxtls_return_t noxtls_hmac_reset(noxtls_hmac_context_t *ctx);
```

Discards any MAC in progress and starts a new one under the same key. No key material is needed again. Valid after a successful `noxtls_hmac_init`, in any later state, until `noxtls_hmac_free`.

**Parameters:**

- `ctx` (in, out): keyed context. Must not be NULL.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if `ctx` is NULL.
- `NOXTLS_RETURN_FAILED` if the context was never keyed or was freed.

### `noxtls_hmac_free`

```c
noxtls_return_t noxtls_hmac_free(noxtls_hmac_context_t *ctx);
```

Zeroes the whole context, including the key-derived state. The context owns no heap memory, so nothing is released. Call it on every context when the key is no longer needed.

**Parameters:**

- `ctx` (in, out): context to wipe. Must not be NULL.

**Returns:** `NOXTLS_RETURN_SUCCESS`, or `NOXTLS_RETURN_NULL` if `ctx` is NULL.

### `noxtls_hmac_compute`

```c
noxtls_return_t noxtls_hmac_compute(noxtls_hash_algos_t hash_algo, const uint8_t *key, uint32_t key_len,
                                    const uint8_t *data, uint32_t data_len, uint8_t *mac, uint32_t *mac_len);
```

Computes an HMAC over one buffer. Equivalent to init, update, final and free on a context on the stack.

**Parameters:**

- `hash_algo` (in): one of the five supported digests.
- `key` (in): key bytes, `key_len` readable bytes. Must not be NULL.
- `key_len` (in): key length in bytes.
- `data` (in): message bytes, `data_len` readable bytes. May be NULL when `data_len` is 0 (empty message).
- `data_len` (in): number of bytes in `data`.
- `mac` (out): receives the MAC. Caller-allocated. Must not be NULL.
- `mac_len` (in, out): on entry, the size of `mac` in bytes. On success, the number of bytes written. If the buffer is too small, it is set to the required size. Must not be NULL.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if `key`, `mac` or `mac_len` is NULL.
- `NOXTLS_RETURN_FAILED` if `mac` is too small.
- `NOXTLS_RETURN_NOT_SUPPORTED` or `NOXTLS_RETURN_INVALID_ALGORITHM` for an unusable `hash_algo`.

### `hmac_compute`

```c
noxtls_return_t hmac_compute(noxtls_hash_algos_t hash_algo, const uint8_t *key, uint32_t key_len,
                             const uint8_t *data, uint32_t data_len, uint8_t *mac, uint32_t *mac_len);
```

Backward-compatible alias of `noxtls_hmac_compute` with the same parameters and return values. Use `noxtls_hmac_compute` in new code.

## Security notes

- Compare MACs in constant time with `noxtls_ct_equal`. Do not use `memcmp`.
- Use a key with at least as many bytes as the MAC length, generated from the [DRBG](./drbg.md) or derived with [HKDF](./kdf.md). Keys shorter than that reduce the security level.
- Call `noxtls_hmac_free` when you are done. The context holds key-derived state until then.
- Do not use one key for both HMAC and another primitive. Derive separate keys with HKDF.
- HMAC-SHA-1 and HMAC-MD5 are not broken by the collision attacks on the underlying hashes, but new designs should use HMAC-SHA-256 or stronger.

## See also

- [Message digest overview](./mdigest.md) and [common hash API](./hash.md)
- [Key derivation (HKDF, PBKDF2)](./kdf.md)
- [AES CMAC](./aes_cmac.md) for a block-cipher based MAC
- [Return codes](./return_codes.md)

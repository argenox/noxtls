---
title: "AES-CMAC"
description: "AES-CMAC (NIST SP 800-38B, RFC 4493) message authentication in NoxTLS: one-shot and streaming functions, sizes, return codes and a complete example."
---

# AES-CMAC

AES-CMAC (NIST SP 800-38B, RFC 4493) computes a 16-byte message authentication code with an AES key. Use it when a protocol specifies it (Bluetooth LE, Matter, EAP, IEEE 802.15.4 key derivation) or when you already have AES, possibly in hardware, and do not want to add a hash function. For general-purpose message authentication, [HMAC](./hmac.md) is the usual choice.

## Header and build flags

```c
#include "noxtls_aes_cmac.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_AES_CMAC` (default ON), requires `NOXTLS_CFG_FEATURE_AES` |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

The whole interface is compiled only when `NOXTLS_FEATURE_AES_CMAC` is set. A key size that is disabled in the build (`NOXTLS_CFG_FEATURE_AES_128`, `_192`, `_256`) is reported when the first block is processed, as `NOXTLS_RETURN_NOT_SUPPORTED`.

## Types and constants

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_AES_128_BIT`, `NOXTLS_AES_192_BIT` or `NOXTLS_AES_256_BIT` |
| MAC | 16 bytes (`NOXTLS_AES_BLOCK_LENGTH`). Protocols that use a shorter MAC take the leading bytes. |
| Message | Any length, including empty |
| `noxtls_aes_cmac_context_t` | Streaming context. Caller-allocated, 80 bytes. Holds a copy of the key until `noxtls_aes_cmac_final` wipes it. Treat the fields as private. |

The subkeys K1 and K2 are derived in `noxtls_aes_cmac_final` and are not stored in the context.

## Example

```c
/* AES-128-CMAC: RFC 4493 example 2 (16-byte message), one-shot and streaming, plus verification. */
#include <stdint.h>
#include <stdio.h>
#include "noxtls_aes.h"
#include "noxtls_aes_cmac.h"
#include "noxtls_ct.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
    static const uint8_t msg[16] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a };
    static const uint8_t expected[16] = {
        0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
        0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c };
    uint8_t mac[16];
    uint8_t mac2[16];
    noxtls_aes_cmac_context_t ctx;

    /* One-shot. */
    if (noxtls_aes_cmac(key, msg, (uint32_t)sizeof(msg), mac, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }

    /* Streaming: same message in two chunks. final wipes the context. */
    if ((noxtls_aes_cmac_init(&ctx, key, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) ||
        (noxtls_aes_cmac_update(&ctx, msg, 5U) != NOXTLS_RETURN_SUCCESS) ||
        (noxtls_aes_cmac_update(&ctx, &msg[5], (uint32_t)sizeof(msg) - 5U) != NOXTLS_RETURN_SUCCESS) ||
        (noxtls_aes_cmac_final(&ctx, mac2) != NOXTLS_RETURN_SUCCESS)) {
        return 1;
    }

    /* Verify in constant time. Never use memcmp on a MAC that an attacker can probe. */
    if ((noxtls_ct_memcmp(mac, expected, sizeof(mac)) != 0) || (noxtls_ct_memcmp(mac2, expected, sizeof(mac2)) != 0)) {
        return 1;
    }
    printf("AES-128-CMAC ok\n");
    return 0;
}
```

## Functions

### `noxtls_aes_cmac`

```c
noxtls_return_t noxtls_aes_cmac(const uint8_t *key,
                                const uint8_t *msg,
                                uint32_t msg_len,
                                uint8_t *mac,
                                noxtls_aes_type_t type);
```

Compute AES-CMAC over a complete message in one call (NIST SP 800-38B, RFC 4493).

Works with AES-128, AES-192 and AES-256 keys. The output is always the full 16-byte MAC; for Bluetooth LE signed writes use the first 12 bytes as the specification directs. To verify a MAC, compute it and compare with noxtls_ct_memcmp, not memcmp.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes as selected by type. Not retained.
- `msg` (in): Message, msg_len bytes. May be NULL only when msg_len is 0.
- `msg_len` (in): Message length in bytes.
- `mac` (out): Receives the 16-byte MAC. Caller-allocated. Must not be NULL. Zeroed on failure.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL, or msg is NULL with msg_len greater than 0. NOXTLS_RETURN_INVALID_PARAM for an unknown type. A block cipher error is passed through.

### `noxtls_aes_cmac_init`

```c
noxtls_return_t noxtls_aes_cmac_init(noxtls_aes_cmac_context_t *ctx,
                                     const uint8_t *key,
                                     noxtls_aes_type_t type);
```

Start a streaming AES-CMAC computation (NIST SP 800-38B, RFC 4493).

**Parameters:**

- `ctx` (out): Caller-allocated context. The key is copied into it and stays there until noxtls_aes_cmac_final wipes it. If you abandon the computation, wipe ctx with noxtls_secure_zero.
- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Copied into ctx.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL. NOXTLS_RETURN_INVALID_PARAM for an unknown type.

### `noxtls_aes_cmac_update`

```c
noxtls_return_t noxtls_aes_cmac_update(noxtls_aes_cmac_context_t *ctx,
                                       const uint8_t *msg,
                                       uint32_t msg_len);
```

Add message bytes to a streaming AES-CMAC computation.

Can be called any number of times with chunks of any size.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_aes_cmac_init.
- `msg` (in): Message chunk, msg_len bytes. May be NULL only when msg_len is 0.
- `msg_len` (in): Chunk length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or msg is NULL with msg_len greater than 0. NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. A block cipher error (for example NOXTLS_RETURN_NOT_SUPPORTED for a key size disabled in this build) is passed through.

### `noxtls_aes_cmac_final`

```c
noxtls_return_t noxtls_aes_cmac_final(noxtls_aes_cmac_context_t *ctx, uint8_t *mac);
```

Finish a streaming AES-CMAC computation and write the 16-byte MAC.

The context, including the key copy, is wiped on success and on a cipher failure. Call noxtls_aes_cmac_init again before reuse. On failure mac is zeroed.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_aes_cmac_init.
- `mac` (out): Receives the 16-byte MAC. Caller-allocated. Protocols that use a truncated MAC take the leading bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or mac is NULL. NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. A block cipher error is passed through.

## Security notes

- Verify a received MAC by computing the MAC and comparing with `noxtls_ct_memcmp`. A byte-by-byte `memcmp` leaks how many leading bytes matched.
- Use a key for CMAC only. Do not reuse an encryption key as a CMAC key.
- Truncating the MAC reduces forgery resistance to 2^(-8 * length). Do not go below 8 bytes unless the protocol fixes it.
- `noxtls_aes_cmac_final` wipes the context. If you abandon a streaming computation before that, wipe the context with `noxtls_secure_zero`.

## See also

- [HMAC](./hmac.md)
- [AES](./aes.md) for the key size type
- [AES CCM](./aes_ccm.md) and [AES GCM](./aes_gcm.md) when you need encryption and authentication together

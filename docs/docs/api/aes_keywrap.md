---
sidebar_position: 10
title: "AES Key Wrap"
description: "AES Key Wrap (RFC 3394) in NoxTLS: wrap and unwrap key material under an AES key-encryption key, with sizes, return codes and a complete example."
keywords:
  - noxtls
  - aes key wrap
  - rfc 3394
  - kek
  - eapol
---

# AES Key Wrap (RFC 3394)

AES Key Wrap protects key material, such as session keys or group keys, under an AES key-encryption key (KEK). NoxTLS implements the RFC 3394 section 2.2 algorithm with the default initial value `A6A6A6A6A6A6A6A6`. Key-transport protocols use it, including IEEE 802.11 EAPOL-Key Key Data encryption. Added in 0.3.0.

## Header and build flags

```c
#include "noxtls_aes_keywrap.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_AES_ECB` (default ON). Key wrap is built on single-block AES-ECB and has no switch of its own. |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Types and constants

| Item | Size |
|---|---|
| KEK | 16, 24 or 32 bytes, selected with `NOXTLS_AES_128_BIT`, `NOXTLS_AES_192_BIT` or `NOXTLS_AES_256_BIT` (see [AES](./aes.md)) |
| `NOXTLS_AES_KW_SEMIBLOCK` | 8. The key wrap semiblock size in bytes. |
| Key data | A multiple of 8 bytes, at least 16 |
| Wrapped output | Key data length + 8 bytes |

The functions are one-shot and keep no state. Buffers are caller-allocated.

## Example

```c
/* AES Key Wrap: RFC 3394 section 4.1 (128-bit key data, 128-bit KEK). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aes_keywrap.h"

int main(void)
{
    static const uint8_t kek[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    static const uint8_t key_data[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    static const uint8_t expected[24] = {
        0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
        0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
        0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5 };
    uint8_t wrapped[sizeof(key_data) + NOXTLS_AES_KW_SEMIBLOCK];   /* always input + 8 bytes */
    uint8_t unwrapped[sizeof(key_data)];

    if (noxtls_aes_key_wrap(kek, NOXTLS_AES_128_BIT, key_data, (uint32_t)sizeof(key_data), wrapped) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(wrapped, expected, sizeof(wrapped)) != 0) {
        return 1;
    }
    if (noxtls_aes_key_unwrap(kek, NOXTLS_AES_128_BIT, wrapped, (uint32_t)sizeof(wrapped), unwrapped) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(unwrapped, key_data, sizeof(key_data)) != 0) {
        return 1;
    }

    /* A modified blob fails the integrity check: NOXTLS_RETURN_FAILED, output cleared. */
    wrapped[3] ^= 0x01U;
    if (noxtls_aes_key_unwrap(kek, NOXTLS_AES_128_BIT, wrapped, (uint32_t)sizeof(wrapped), unwrapped) != NOXTLS_RETURN_FAILED) {
        return 1;
    }
    printf("AES key wrap ok\n");
    return 0;
}
```

## Functions

### `noxtls_aes_key_wrap`

```c
noxtls_return_t noxtls_aes_key_wrap(const uint8_t *kek,
                                    noxtls_aes_type_t type,
                                    const uint8_t *plain,
                                    uint32_t plain_len,
                                    uint8_t *wrapped);
```

Wrap key data with AES Key Wrap (RFC 3394 section 2.2.1, NIST SP 800-38F KW).

Uses the default initial value A6A6A6A6A6A6A6A6. The output is 8 bytes longer than the input.

**Parameters:**

- `kek` (in): Key-encryption key: 16, 24 or 32 bytes as selected by type. Not retained.
- `type` (in): AES key size of kek: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `plain` (in): Key data to wrap, plain_len bytes.
- `plain_len` (in): Length of plain in bytes: a multiple of 8, at least 16.
- `wrapped` (out): Caller-allocated buffer of plain_len + 8 bytes. Must not overlap plain.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_INVALID_PARAM for an unknown type or an invalid plain_len. A block cipher error is passed through.

### `noxtls_aes_key_unwrap`

```c
noxtls_return_t noxtls_aes_key_unwrap(const uint8_t *kek,
                                      noxtls_aes_type_t type,
                                      const uint8_t *wrapped,
                                      uint32_t wrapped_len,
                                      uint8_t *plain);
```

Unwrap key data and verify its integrity check value (RFC 3394 section 2.2.2).

**Parameters:**

- `kek` (in): Key-encryption key: 16, 24 or 32 bytes as selected by type. Not retained.
- `type` (in): AES key size of kek: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `wrapped` (in): Wrapped key data, wrapped_len bytes.
- `wrapped_len` (in): Length of wrapped in bytes: a multiple of 8, at least 24.
- `plain` (out): Caller-allocated buffer of wrapped_len - 8 bytes. Cleared on failure. Must not overlap wrapped.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_INVALID_PARAM for an unknown type or an invalid wrapped_len. NOXTLS_RETURN_FAILED when the integrity check fails (wrong KEK or modified data). A block cipher error is passed through.

### `noxtls_aes_keywrap_self_test`

```c
noxtls_return_t noxtls_aes_keywrap_self_test(void);
```

Run the RFC 3394 section 4.1 known-answer test (128-bit KEK, 128-bit key data).

**Returns:** NOXTLS_RETURN_SUCCESS when wrap and unwrap match the vector. NOXTLS_RETURN_FAILED otherwise.

## Security notes

- Treat `NOXTLS_RETURN_FAILED` from unwrap as tampering or a wrong KEK. Do not use the output buffer, which has already been cleared.
- The integrity check in unwrap is constant time.
- RFC 3394 accepts only key data that is a multiple of 64 bits. Key Wrap with Padding (RFC 5649) is not supported.
- Wipe unwrapped key material with `noxtls_secure_zero` when you no longer need it.

## See also

- [AES](./aes.md) for the key size type
- [AES ECB](./aes_ecb.md)
- [Key derivation](./kdf.md)

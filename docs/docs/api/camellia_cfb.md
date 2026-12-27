---
sidebar_position: 21
title: "Camellia - CFB"
description: "Camellia in CFB mode (Cipher Feedback, 128-bit feedback) in NoxTLS: one-shot encrypt and decrypt functions, sizes, return codes and a complete example."
---

# Camellia - CFB

Camellia-CFB (Cipher Feedback, 128-bit feedback) encrypts the previous ciphertext block to produce the keystream for the next block. There is no padding. The rules are the same as for [AES CFB](./aes_cfb.md); only the block cipher differs.

## Header and build flags

```c
#include "noxtls_camellia.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_CAMELLIA` (default ON). All Camellia modes are built together. |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Types and constants

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_CAMELLIA_128_BIT`, `NOXTLS_CAMELLIA_192_BIT` or `NOXTLS_CAMELLIA_256_BIT` |
| Block | `NOXTLS_CAMELLIA_BLOCK_LENGTH` = 16 bytes |
| IV | 16 bytes. `NULL` selects all zeros, which is only acceptable for a single-use key. |
| Input | Any length. |
| Output | Same length as the input. May be the input buffer (in place). |

The functions are one-shot and keep no state. Buffers are caller-allocated. For data that arrives in chunks, use the streaming interface on the [Camellia](./camellia.md) page.

## Example

```c
/* Camellia-128-CFB128 round trip: no padding, any length. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_camellia.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };
    /* Use a unique IV per message. Fixed here for the demo. */
    static const uint8_t iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    static const uint8_t msg[] = "stream mode message";
    uint8_t cipher[sizeof(msg)];
    uint8_t plain[sizeof(msg)];

    if (noxtls_camellia_encrypt_cfb(key, msg, (uint32_t)sizeof(msg), iv, cipher, NOXTLS_CAMELLIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (noxtls_camellia_decrypt_cfb(key, cipher, (uint32_t)sizeof(cipher), iv, plain, NOXTLS_CAMELLIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if ((memcmp(cipher, msg, sizeof(msg)) == 0) || (memcmp(plain, msg, sizeof(msg)) != 0)) {
        return 1;
    }
    printf("Camellia-128-CFB128 ok\n");
    return 0;
}
```

## Functions

### `noxtls_camellia_encrypt_cfb`

```c
noxtls_return_t noxtls_camellia_encrypt_cfb(const uint8_t *key,
                                            const uint8_t *data,
                                            uint32_t data_len,
                                            const uint8_t *iv,
                                            uint8_t *output,
                                            noxtls_camellia_type_t type);
```

Encrypt with Camellia-CFB128 (128-bit feedback).

Any length is accepted and no padding is used. On a block cipher failure the output is zeroed.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV. Must be unique per message under one key. NULL selects an all-zero IV, which is only acceptable for single-use keys and test vectors.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_camellia_decrypt_cfb`

```c
noxtls_return_t noxtls_camellia_decrypt_cfb(const uint8_t *key,
                                            const uint8_t *data,
                                            uint32_t data_len,
                                            const uint8_t *iv,
                                            uint8_t *output,
                                            noxtls_camellia_type_t type);
```

Decrypt with Camellia-CFB128 (128-bit feedback).

Inverse of noxtls_camellia_encrypt_cfb. On a block cipher failure the output is zeroed.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV used for encryption. NULL selects an all-zero IV.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

## Security notes

- Use a unique IV for every message under one key.
- CFB does not detect modification. Authenticate the IV and ciphertext with [HMAC](./hmac.md) and verify before you decrypt.
- Prefer AES unless Camellia is required by a protocol, customer or regulator.

## See also

- [Camellia](./camellia.md) for shared types, the streaming interface and the self-test
- [AES CFB](./aes_cfb.md)

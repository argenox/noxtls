---
sidebar_position: 14
title: "ARIA - CTR"
description: "ARIA in CTR mode (Counter) in NoxTLS: one-shot encrypt and decrypt functions, sizes, return codes and a complete example."
---

# ARIA - CTR

ARIA-CTR (Counter) encrypts a 16-byte counter block to produce a keystream and XORs it with the data. The counter block is incremented as a 128-bit big-endian integer after each block. There is no padding. The rules are the same as for [AES CTR](./aes_ctr.md); only the block cipher differs.

`noxtls_aria_decrypt_ctr` calls `noxtls_aria_encrypt_ctr`: the mode is its own inverse.

## Header and build flags

```c
#include "noxtls_aria.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_ARIA` (default ON). All ARIA modes are built together. |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Types and constants

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_ARIA_128_BIT`, `NOXTLS_ARIA_192_BIT` or `NOXTLS_ARIA_256_BIT` |
| Block | `NOXTLS_ARIA_BLOCK_LENGTH` = 16 bytes |
| Counter block (`iv`) | 16 bytes, required. A `NULL` pointer returns `NOXTLS_RETURN_INVALID_PARAM`. |
| Input | Any length. |
| Output | Same length as the input. May be the input buffer (in place). |

The functions are one-shot and keep no state. Buffers are caller-allocated. For data that arrives in chunks, use the streaming interface on the [ARIA](./aria.md) page.

## Example

```c
/* ARIA-128-CTR round trip: no padding, any length. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aria.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    /* Initial counter block. Never reuse a (key, counter block) pair. */
    static const uint8_t counter[16] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    static const uint8_t msg[] = "stream mode message";
    uint8_t cipher[sizeof(msg)];
    uint8_t plain[sizeof(msg)];

    if (noxtls_aria_encrypt_ctr(key, msg, (uint32_t)sizeof(msg), counter, cipher, NOXTLS_ARIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (noxtls_aria_decrypt_ctr(key, cipher, (uint32_t)sizeof(cipher), counter, plain, NOXTLS_ARIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if ((memcmp(cipher, msg, sizeof(msg)) == 0) || (memcmp(plain, msg, sizeof(msg)) != 0)) {
        return 1;
    }
    printf("ARIA-128-CTR ok\n");
    return 0;
}
```

## Functions

### `noxtls_aria_encrypt_ctr`

```c
noxtls_return_t noxtls_aria_encrypt_ctr(const uint8_t *key,
                                        const uint8_t *data,
                                        uint32_t data_len,
                                        const uint8_t *iv,
                                        uint8_t *output,
                                        noxtls_aria_type_t type);
```

Encrypt with ARIA-CTR.

The 16-byte counter block is incremented as one 128-bit big-endian integer after each block. Any length is accepted and no padding is used.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte initial counter block. Required. A (key, counter block) pair must never be reused.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data, output or iv is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aria_decrypt_ctr`

```c
noxtls_return_t noxtls_aria_decrypt_ctr(const uint8_t *key,
                                        const uint8_t *data,
                                        uint32_t data_len,
                                        const uint8_t *iv,
                                        uint8_t *output,
                                        noxtls_aria_type_t type);
```

Decrypt with ARIA-CTR.

CTR is its own inverse: this function calls noxtls_aria_encrypt_ctr with the same arguments.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte initial counter block used for encryption.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data, output or iv is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

## Security notes

- A (key, counter block) pair must never be used twice. Overlapping counter ranges reveal the XOR of the plaintexts.
- CTR does not detect modification. Authenticate the counter block and ciphertext with [HMAC](./hmac.md).
- Prefer AES unless ARIA is required by a protocol, customer or regulator.

## See also

- [ARIA](./aria.md) for shared types, the streaming interface and the self-test
- [AES CTR](./aes_ctr.md)

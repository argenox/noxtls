---
sidebar_position: 12
title: "ARIA - ECB"
description: "ARIA in ECB mode (Electronic Codebook) in NoxTLS: one-shot encrypt and decrypt functions, sizes, return codes and a complete example."
---

# ARIA - ECB

ARIA-ECB (Electronic Codebook) encrypts each 16-byte block independently. It has no IV and no chaining, so identical plaintext blocks give identical ciphertext blocks. Use it for single blocks only. The rules are the same as for [AES ECB](./aes_ecb.md); only the block cipher differs.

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
| IV | None. The `iv` argument is ignored; pass `NULL`. |
| Encrypt input | Any length. A final partial block is filled with bytes equal to the number of missing bytes. Block-aligned input gets no padding block, so this is not complete PKCS#7. Pass whole blocks. |
| Encrypt output | Input length rounded up to a multiple of 16. |
| Decrypt input | A multiple of 16 bytes. Other lengths return `NOXTLS_RETURN_INVALID_BLOCK_SIZE`. Padding is not removed. |

The functions are one-shot and keep no state. Buffers are caller-allocated. For data that arrives in chunks, use the streaming interface on the [ARIA](./aria.md) page.

## Example

```c
/* ARIA-128-ECB single block, RFC 5794 A.1 known answer. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aria.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    static const uint8_t plain[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    static const uint8_t expected[16] = {
        0xd7, 0x18, 0xfb, 0xd6, 0xab, 0x64, 0x4c, 0x73,
        0x9d, 0xa9, 0x5f, 0x3b, 0xe6, 0x45, 0x17, 0x78 };
    uint8_t cipher[16];
    uint8_t back[16];

    /* Pass whole 16-byte blocks. The iv argument is unused. */
    if (noxtls_aria_encrypt_ecb(key, plain, sizeof(plain), NULL, cipher, NOXTLS_ARIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (noxtls_aria_decrypt_ecb(key, cipher, sizeof(cipher), NULL, back, NOXTLS_ARIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if ((memcmp(cipher, expected, 16) != 0) || (memcmp(back, plain, 16) != 0)) {
        return 1;
    }
    printf("ARIA-128-ECB ok\n");
    return 0;
}
```

## Functions

### `noxtls_aria_encrypt_ecb`

```c
noxtls_return_t noxtls_aria_encrypt_ecb(const uint8_t *key,
                                        const uint8_t *data,
                                        uint32_t data_len,
                                        const uint8_t *iv,
                                        uint8_t *output,
                                        noxtls_aria_type_t type);
```

Encrypt with ARIA-ECB.

Each 16-byte block is encrypted independently. If data_len is not a multiple of 16, the final partial block is filled with bytes equal to the number of missing bytes and one full ciphertext block is written for it. An input that is already a whole number of blocks gets no padding block, so this is not complete PKCS#7 padding: pad the data yourself and pass whole blocks when the receiver must recover the exact length.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): Unused. Pass NULL.
- `output` (out): Caller-allocated buffer of data_len rounded up to a multiple of 16 bytes. May be exactly data when data_len is a multiple of 16.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is within 15 bytes of UINT32_MAX. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aria_decrypt_ecb`

```c
noxtls_return_t noxtls_aria_decrypt_ecb(const uint8_t *key,
                                        const uint8_t *data,
                                        uint32_t data_len,
                                        const uint8_t *iv,
                                        uint8_t *output,
                                        noxtls_aria_type_t type);
```

Decrypt whole blocks with ARIA-ECB.

No padding is removed.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): Unused. Pass NULL.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

## Security notes

- ECB leaks structure in any data longer than one block and gives no integrity protection.
- For messages use another mode with a MAC, or an AEAD such as [AES GCM](./aes_gcm.md).
- Prefer AES unless ARIA is required by a protocol, customer or regulator.

## See also

- [ARIA](./aria.md) for shared types, the streaming interface and the self-test
- [AES ECB](./aes_ecb.md)

---
sidebar_position: 18
title: "Camellia - ECB"
description: "Camellia in ECB mode (Electronic Codebook) in NoxTLS: one-shot encrypt and decrypt functions, sizes, return codes and a complete example."
---

# Camellia - ECB

Camellia-ECB (Electronic Codebook) encrypts each 16-byte block independently. It has no IV and no chaining, so identical plaintext blocks give identical ciphertext blocks. Use it for single blocks only. The rules are the same as for [AES ECB](./aes_ecb.md); only the block cipher differs.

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
| IV | None. The `iv` argument is ignored; pass `NULL`. |
| Input | A multiple of 16 bytes for both directions. Other lengths return `NOXTLS_RETURN_INVALID_BLOCK_SIZE`. |
| Output | Same length as the input. |

The functions are one-shot and keep no state. Buffers are caller-allocated. For data that arrives in chunks, use the streaming interface on the [Camellia](./camellia.md) page.

## Example

```c
/* Camellia-128-ECB single block, RFC 3713 Appendix A known answer. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_camellia.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };
    static const uint8_t plain[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };
    static const uint8_t expected[16] = {
        0x67, 0x67, 0x31, 0x38, 0x54, 0x96, 0x69, 0x73,
        0x08, 0x57, 0x06, 0x56, 0x48, 0xea, 0xbe, 0x43 };
    uint8_t cipher[16];
    uint8_t back[16];

    /* Pass whole 16-byte blocks. The iv argument is unused. */
    if (noxtls_camellia_encrypt_ecb(key, plain, sizeof(plain), NULL, cipher, NOXTLS_CAMELLIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (noxtls_camellia_decrypt_ecb(key, cipher, sizeof(cipher), NULL, back, NOXTLS_CAMELLIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if ((memcmp(cipher, expected, 16) != 0) || (memcmp(back, plain, 16) != 0)) {
        return 1;
    }
    printf("Camellia-128-ECB ok\n");
    return 0;
}
```

## Functions

### `noxtls_camellia_encrypt_ecb`

```c
noxtls_return_t noxtls_camellia_encrypt_ecb(const uint8_t *key,
                                            const uint8_t *data,
                                            uint32_t data_len,
                                            const uint8_t *iv,
                                            uint8_t *output,
                                            noxtls_camellia_type_t type);
```

Encrypt with Camellia-ECB.

Each 16-byte block is encrypted independently. No padding is added. On a block cipher failure the output is zeroed.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): Unused. Pass NULL.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place).
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16.

### `noxtls_camellia_decrypt_ecb`

```c
noxtls_return_t noxtls_camellia_decrypt_ecb(const uint8_t *key,
                                            const uint8_t *data,
                                            uint32_t data_len,
                                            const uint8_t *iv,
                                            uint8_t *output,
                                            noxtls_camellia_type_t type);
```

Decrypt whole blocks with Camellia-ECB.

No padding is removed. On a block cipher failure the output is zeroed.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): Unused. Pass NULL.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

## Security notes

- ECB leaks structure in any data longer than one block and gives no integrity protection.
- For messages use another mode with a MAC, or an AEAD such as [AES GCM](./aes_gcm.md).
- Prefer AES unless Camellia is required by a protocol, customer or regulator.

## See also

- [Camellia](./camellia.md) for shared types, the streaming interface and the self-test
- [AES ECB](./aes_ecb.md)

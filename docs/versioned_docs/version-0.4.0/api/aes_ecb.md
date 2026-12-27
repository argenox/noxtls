---
sidebar_position: 3
title: "AES ECB"
description: "AES ECB C API reference for NoxTLS: functions, parameters and return values."
---

# AES ECB

AES-ECB (Electronic Codebook, NIST SP 800-38A) encrypts each 16-byte block independently with the same key. It has no IV and no chaining. Use it for a single block or as the building block of another construction. Do not use it for messages.

## Header and build flags

```c
#include "noxtls_aes.h"
```

| Item | Value |
|---|---|
| CMake options | `NOXTLS_CFG_FEATURE_AES` (default ON), `NOXTLS_CFG_FEATURE_AES_ECB` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

Each key size has its own switch: `NOXTLS_CFG_FEATURE_AES_128`, `NOXTLS_CFG_FEATURE_AES_192`, `NOXTLS_CFG_FEATURE_AES_256` (all default ON). A call with a disabled key size returns `NOXTLS_RETURN_NOT_SUPPORTED`.

## Sizes and types

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_AES_128_BIT`, `NOXTLS_AES_192_BIT` or `NOXTLS_AES_256_BIT` |
| Block | `NOXTLS_AES_BLOCK_LENGTH` = 16 bytes |
| Input | A multiple of 16 bytes. Other lengths return `NOXTLS_RETURN_INVALID_BLOCK_SIZE`. No padding is added or removed. |
| Output | Same length as the input. Caller-allocated. May be the input buffer (in place). |
| IV | None. The `iv` argument is ignored; pass `NULL`. |

The functions are one-shot and keep no state. The expanded key lives on the stack during the call and is wiped before return.

## Example

```c
/* AES-128-ECB single block, FIPS 197 Appendix C.1 known answer. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aes.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    static const uint8_t plain[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    static const uint8_t expected[16] = {
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a };
    uint8_t cipher[16];
    uint8_t back[16];

    /* data_len must be a multiple of 16. The iv argument is unused. */
    if (noxtls_aes_encrypt_ecb(key, plain, sizeof(plain), NULL, cipher, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (noxtls_aes_decrypt_ecb(key, cipher, sizeof(cipher), NULL, back, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if ((memcmp(cipher, expected, 16) != 0) || (memcmp(back, plain, 16) != 0)) {
        return 1;
    }
    printf("AES-128-ECB ok\n");
    return 0;
}
```

## Security notes

- Identical plaintext blocks give identical ciphertext blocks, so ECB leaks structure in any data longer than one block.
- ECB gives no integrity protection. An attacker can reorder, drop or replay blocks.
- Valid uses: one-block operations such as key wrapping primitives or deriving a mask, and test vectors.
- For messages, use [AES GCM](./aes_gcm.md), [AES CCM](./aes_ccm.md) or [ChaCha20-Poly1305](./chacha20_poly1305.md).

## See also

- [AES](./aes.md) for the streaming interface and shared types
- [AES Key Wrap](./aes_keywrap.md), which is built on single-block ECB

## API

### `noxtls_aes_encrypt_ecb`

```c
noxtls_return_t noxtls_aes_encrypt_ecb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aes_type_t type);
```

Encrypt whole blocks with AES-ECB (NIST SP 800-38A section 6.1).

Each 16-byte block is encrypted independently. No padding is added. The expanded key is wiped from the stack before return. If the block cipher fails after processing started, output is zeroed.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): Unused. Pass NULL.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aes_decrypt_ecb`

```c
noxtls_return_t noxtls_aes_decrypt_ecb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aes_type_t type);
```

Decrypt whole blocks with AES-ECB (NIST SP 800-38A section 6.1).

Inverse of noxtls_aes_encrypt_ecb. No padding is removed. The expanded key is wiped from the stack before return. If the block cipher fails after processing started, output is zeroed.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): Unused. Pass NULL.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.


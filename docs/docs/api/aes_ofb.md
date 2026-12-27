---
sidebar_position: 7
title: "AES OFB"
description: "AES OFB C API reference for NoxTLS: functions, parameters and return values."
---

# AES OFB

AES-OFB (Output Feedback, NIST SP 800-38A) generates a keystream by encrypting the IV repeatedly and XORs it with the data. There is no padding, and the same function encrypts and decrypts. NoxTLS provides it for interoperability with existing formats.

## Header and build flags

```c
#include "noxtls_aes.h"
```

| Item | Value |
|---|---|
| CMake options | `NOXTLS_CFG_FEATURE_AES` (default ON), `NOXTLS_CFG_FEATURE_AES_OFB` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

Each key size has its own switch: `NOXTLS_CFG_FEATURE_AES_128`, `NOXTLS_CFG_FEATURE_AES_192`, `NOXTLS_CFG_FEATURE_AES_256` (all default ON). A call with a disabled key size returns `NOXTLS_RETURN_NOT_SUPPORTED`.

## Sizes and types

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_AES_128_BIT`, `NOXTLS_AES_192_BIT` or `NOXTLS_AES_256_BIT` |
| Block | `NOXTLS_AES_BLOCK_LENGTH` = 16 bytes |
| IV | 16 bytes, required. `NULL` returns `NOXTLS_RETURN_INVALID_PARAM`. |
| Input | Any length. |
| Output | Same length as the input. May be the input buffer (in place). |

There is one function, `noxtls_aes_encrypt_ofb`. Call it again with the same key and IV to decrypt. For data that arrives in chunks, use the streaming interface on the [AES](./aes.md) page with `NOXTLS_AES_OFB`.

## Example

```c
/* AES-128-OFB encrypt and decrypt. First block checked against NIST SP 800-38A F.4.1. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aes.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
    /* Use a unique IV per message. Fixed here to match the vector. */
    static const uint8_t iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    static const uint8_t msg[21] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        'h', 'e', 'l', 'l', 'o' };
    static const uint8_t expected_block0[16] = {
        0x3b, 0x3f, 0xd9, 0x2e, 0xb7, 0x2d, 0xad, 0x20,
        0x33, 0x34, 0x49, 0xf8, 0xe8, 0x3c, 0xfb, 0x4a };
    uint8_t cipher[sizeof(msg)];
    uint8_t plain[sizeof(msg)];

    /* Any length works: no padding. */
    if (noxtls_aes_encrypt_ofb(key, msg, sizeof(msg), iv, cipher, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(cipher, expected_block0, 16) != 0) {
        return 1;
    }
    /* OFB decryption is the same call with the same key and IV. */
    if (noxtls_aes_encrypt_ofb(key, cipher, sizeof(cipher), iv, plain, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(plain, msg, sizeof(msg)) != 0) {
        return 1;
    }
    printf("AES-128-OFB ok\n");
    return 0;
}
```

## Security notes

- Use a unique IV for every message under one key. Reusing an IV reuses the keystream and reveals the XOR of the plaintexts.
- OFB does not detect modification. Authenticate the IV and ciphertext with [HMAC](./hmac.md) and verify before you decrypt.
- The keystream is sequential: there is no random access. [AES CTR](./aes_ctr.md) is the usual choice when you control the format.

## See also

- [AES](./aes.md) for the streaming interface and shared types

## API

### `noxtls_aes_encrypt_ofb`

```c
noxtls_return_t noxtls_aes_encrypt_ofb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aes_type_t type);
```

Encrypt or decrypt with AES-OFB (NIST SP 800-38A section 6.4).

OFB is its own inverse: call the same function with the same key and IV to decrypt. Any length is accepted and no padding is used. The expanded key is wiped from the stack before return. If the block cipher fails after processing started, output is zeroed.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Input (plaintext or ciphertext), data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV. Required. Must be unique per message under one key.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_PARAM if iv is NULL. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.


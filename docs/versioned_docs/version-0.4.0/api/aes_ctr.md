---
sidebar_position: 5
title: "AES CTR"
description: "AES CTR C API reference for NoxTLS: functions, parameters and return values."
---

# AES CTR

AES-CTR (Counter mode, NIST SP 800-38A) encrypts a 16-byte counter block to produce a keystream and XORs it with the data. There is no padding, and the same function encrypts and decrypts.

## Header and build flags

```c
#include "noxtls_aes.h"
```

| Item | Value |
|---|---|
| CMake options | `NOXTLS_CFG_FEATURE_AES` (default ON), `NOXTLS_CFG_FEATURE_AES_CTR` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

Each key size has its own switch: `NOXTLS_CFG_FEATURE_AES_128`, `NOXTLS_CFG_FEATURE_AES_192`, `NOXTLS_CFG_FEATURE_AES_256` (all default ON). A call with a disabled key size returns `NOXTLS_RETURN_NOT_SUPPORTED`.

## Sizes and types

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_AES_128_BIT`, `NOXTLS_AES_192_BIT` or `NOXTLS_AES_256_BIT` |
| Block | `NOXTLS_AES_BLOCK_LENGTH` = 16 bytes |
| Counter block (`iv`) | 16 bytes, required. The whole block is incremented as a 128-bit big-endian integer after each 16 bytes of data. |
| Input | Any length. |
| Output | Same length as the input. May be the input buffer (in place). |

There is one function, `noxtls_aes_encrypt_ctr`. Call it again with the same key and counter block to decrypt. For data that arrives in chunks, use the streaming interface on the [AES](./aes.md) page with `NOXTLS_AES_CTR`.

## Example

```c
/* AES-128-CTR encrypt and decrypt. First block checked against NIST SP 800-38A F.5.1. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aes.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
    /* Initial counter block. Never reuse a (key, counter block) pair. */
    static const uint8_t counter[16] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    static const uint8_t msg[21] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        'h', 'e', 'l', 'l', 'o' };
    static const uint8_t expected_block0[16] = {
        0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26,
        0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce };
    uint8_t cipher[sizeof(msg)];
    uint8_t plain[sizeof(msg)];

    /* Any length works: no padding. */
    if (noxtls_aes_encrypt_ctr(key, msg, sizeof(msg), counter, cipher, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(cipher, expected_block0, 16) != 0) {
        return 1;
    }
    /* CTR decryption is the same call with the same key and counter block. */
    if (noxtls_aes_encrypt_ctr(key, cipher, sizeof(cipher), counter, plain, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(plain, msg, sizeof(msg)) != 0) {
        return 1;
    }
    printf("AES-128-CTR ok\n");
    return 0;
}
```

## Security notes

- A (key, counter block) pair must never be used twice. Two messages encrypted with overlapping counter ranges reveal the XOR of their plaintexts.
- A common layout is a per-message nonce in the leading 8 to 12 bytes and a block counter that starts at zero in the trailing bytes. A message of n bytes consumes ceil(n / 16) counter values.
- CTR does not detect modification. Flipping a ciphertext bit flips the same plaintext bit. Add [HMAC](./hmac.md) or [AES-CMAC](./aes_cmac.md) over the nonce and ciphertext, or use [AES GCM](./aes_gcm.md).

## See also

- [AES](./aes.md) for the streaming interface and shared types
- [AES GCM](./aes_gcm.md) for CTR with built-in authentication

## API

### `noxtls_aes_encrypt_ctr`

```c
noxtls_return_t noxtls_aes_encrypt_ctr(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aes_type_t type);
```

Encrypt or decrypt with AES-CTR (NIST SP 800-38A section 6.5).

CTR is its own inverse: call the same function with the same key and counter block to decrypt. The whole 16-byte counter block is incremented as one 128-bit big-endian integer after each block. Any length is accepted and no padding is used. The expanded key is wiped from the stack before return. If the block cipher fails after processing started, output is zeroed.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Input (plaintext or ciphertext), data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte initial counter block. Required. A (key, counter block) pair must never be reused, including the counter ranges consumed by earlier messages.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data, output or iv is NULL. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.


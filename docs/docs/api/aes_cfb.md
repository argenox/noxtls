---
sidebar_position: 6
title: "AES CFB"
description: "AES CFB C API reference for NoxTLS: functions, parameters and return values."
---

# AES CFB

AES-CFB (Cipher Feedback, NIST SP 800-38A) with 128-bit feedback (CFB128). The previous ciphertext block is encrypted to produce the keystream for the next block. There is no padding. NoxTLS provides it for interoperability with existing formats.

## Header and build flags

```c
#include "noxtls_aes.h"
```

| Item | Value |
|---|---|
| CMake options | `NOXTLS_CFG_FEATURE_AES` (default ON), `NOXTLS_CFG_FEATURE_AES_CFB` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

Each key size has its own switch: `NOXTLS_CFG_FEATURE_AES_128`, `NOXTLS_CFG_FEATURE_AES_192`, `NOXTLS_CFG_FEATURE_AES_256` (all default ON). A call with a disabled key size returns `NOXTLS_RETURN_NOT_SUPPORTED`.

## Sizes and types

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_AES_128_BIT`, `NOXTLS_AES_192_BIT` or `NOXTLS_AES_256_BIT` |
| Block | `NOXTLS_AES_BLOCK_LENGTH` = 16 bytes |
| IV | 16 bytes, required. `NULL` returns `NOXTLS_RETURN_INVALID_PARAM`. |
| Feedback width | 128 bits (CFB128). CFB1 and CFB8 are not implemented. |
| Input | Any length. |
| Output | Same length as the input. May be the input buffer (in place). |

The one-shot interface has an encrypt function only. CFB decryption is a different operation from encryption, so decrypt with the streaming interface: `noxtls_aes_init` with `NOXTLS_AES_CFB` and `NOXTLS_AES_OP_DECRYPT`, as the example shows.

## Example

```c
/* AES-128-CFB128: one-shot encrypt, streaming decrypt. First block checked against NIST SP 800-38A F.3.13. */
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
    if (noxtls_aes_encrypt_cfb(key, msg, sizeof(msg), iv, cipher, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(cipher, expected_block0, 16) != 0) {
        return 1;
    }
    /* There is no one-shot CFB decrypt. Use the streaming API with NOXTLS_AES_OP_DECRYPT. */
    {
        noxtls_aes_context_t ctx;
        uint32_t out_len = 0;
        uint32_t fin_len = 0;

        if (noxtls_aes_init(&ctx, key, iv, NOXTLS_AES_128_BIT, NOXTLS_AES_CFB, NOXTLS_AES_OP_DECRYPT) != NOXTLS_RETURN_SUCCESS) {
            return 1;
        }
        if (noxtls_aes_update(&ctx, cipher, sizeof(cipher), plain, &out_len) != NOXTLS_RETURN_SUCCESS) {
            noxtls_aes_free(&ctx);
            return 1;
        }
        /* final writes nothing for CFB and wipes the context. */
        if ((noxtls_aes_final(&ctx, NULL, &fin_len) != NOXTLS_RETURN_SUCCESS) || (out_len != sizeof(cipher))) {
            return 1;
        }
    }
    if (memcmp(plain, msg, sizeof(msg)) != 0) {
        return 1;
    }
    printf("AES-128-CFB128 ok\n");
    return 0;
}
```

## Security notes

- Use a unique IV for every message under one key. Reusing an IV leaks the XOR of the first plaintext blocks and more for equal prefixes.
- CFB does not detect modification. Authenticate the IV and ciphertext with [HMAC](./hmac.md) and verify before you decrypt.
- For new designs use [AES GCM](./aes_gcm.md) or [ChaCha20-Poly1305](./chacha20_poly1305.md).

## See also

- [AES](./aes.md) for the streaming interface used for CFB decryption

## API

### `noxtls_aes_encrypt_cfb`

```c
noxtls_return_t noxtls_aes_encrypt_cfb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aes_type_t type);
```

Encrypt data with AES-CFB.

**Parameters:**

- `key`: AES key bytes for the selected key size.
- `data`: Input plaintext buffer.
- `data_len`: Input length in bytes.
- `iv`: Initialization vector of NOXTLS_AES_BLOCK_LENGTH bytes.
- `output`: Output ciphertext buffer.
- `type`: AES key size selector.

**Returns:** NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.

### `noxtls_aes_encrypt_cfb8`

```c
noxtls_return_t noxtls_aes_encrypt_cfb8(const uint8_t *key, const uint8_t *data, uint32_t data_len, const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type);
```

AES-CFB8 encryption (SP 800-38A, 8-bit segments).

**Parameters:**

- `key`: AES key bytes.
- `data`: Plaintext.
- `data_len`: Length in bytes.
- `iv`: 16-byte IV (not modified).
- `output`: Ciphertext; may be exactly `data`.
- `type`: AES key size selector.

**Returns:** NOXTLS_RETURN_SUCCESS or an error code.

### `noxtls_aes_decrypt_cfb8`

```c
noxtls_return_t noxtls_aes_decrypt_cfb8(const uint8_t *key, const uint8_t *data, uint32_t data_len, const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type);
```

AES-CFB8 decryption; parameters as for noxtls_aes_encrypt_cfb8().

### `noxtls_aes_encrypt_cfb1`

```c
noxtls_return_t noxtls_aes_encrypt_cfb1(const uint8_t *key, const uint8_t *data, uint32_t bit_len, const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type);
```

AES-CFB1 encryption (SP 800-38A, 1-bit segments). Bits are processed most significant first. Unused low bits of the last output byte are set to zero.

**Parameters:**

- `key`: AES key bytes.
- `data`: Plaintext, (bit_len + 7) / 8 bytes.
- `bit_len`: Length in BITS.
- `iv`: 16-byte IV (not modified).
- `output`: Ciphertext; may be exactly `data`.
- `type`: AES key size selector.

**Returns:** NOXTLS_RETURN_SUCCESS or an error code.

### `noxtls_aes_decrypt_cfb1`

```c
noxtls_return_t noxtls_aes_decrypt_cfb1(const uint8_t *key, const uint8_t *data, uint32_t bit_len, const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type);
```

AES-CFB1 decryption; parameters as for noxtls_aes_encrypt_cfb1().


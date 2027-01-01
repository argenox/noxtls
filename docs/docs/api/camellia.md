---
sidebar_position: 13
title: "Camellia"
description: "Camellia C API reference for NoxTLS: functions, parameters and return values."
---

# Camellia

Camellia is a 128-bit block cipher with 128, 192 and 256-bit keys (RFC 3713, ISO/IEC 18033-3). TLS defines Camellia cipher suites in RFC 5932 and RFC 6367. This page covers the run-time mode dispatcher, the streaming interface and the self-test. The one-shot functions for each mode are described here and, with a complete example each, on the per-mode pages.

## Modes of operation

| Page | Functions | Padding |
|---|---|---|
| [Camellia ECB](./camellia_ecb.md) | `noxtls_camellia_encrypt_ecb`, `noxtls_camellia_decrypt_ecb` | None. Whole blocks only. |
| [Camellia CBC](./camellia_cbc.md) | `noxtls_camellia_encrypt_cbc`, `noxtls_camellia_decrypt_cbc` | Partial final block is zero-padded on encryption. |
| [Camellia CTR](./camellia_ctr.md) | `noxtls_camellia_encrypt_ctr`, `noxtls_camellia_decrypt_ctr` | None. Any length. |
| [Camellia CFB](./camellia_cfb.md) | `noxtls_camellia_encrypt_cfb`, `noxtls_camellia_decrypt_cfb` | None. Any length. |
| [Camellia OFB](./camellia_ofb.md) | `noxtls_camellia_encrypt_ofb`, `noxtls_camellia_decrypt_ofb` | None. Any length. |

Camellia has no AEAD mode in NoxTLS. Add a MAC ([HMAC](./hmac.md)) to every mode, or use [AES GCM](./aes_gcm.md) or [ChaCha20-Poly1305](./chacha20_poly1305.md) when the protocol allows it.

## Header and build flags

```c
#include "noxtls_camellia.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_CAMELLIA` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Sizes and types

| Type or macro | Meaning |
|---|---|
| `noxtls_camellia_type_t` | Key size selector: `NOXTLS_CAMELLIA_128_BIT` (16-byte key), `NOXTLS_CAMELLIA_192_BIT` (24 bytes), `NOXTLS_CAMELLIA_256_BIT` (32 bytes). An unknown value returns `NOXTLS_RETURN_INVALID_KEY_SIZE`. |
| `noxtls_camellia_mode_t` | `NOXTLS_CAMELLIA_ECB`, `NOXTLS_CAMELLIA_CBC`, `NOXTLS_CAMELLIA_CTR`, `NOXTLS_CAMELLIA_CFB`, `NOXTLS_CAMELLIA_OFB` |
| `noxtls_camellia_operation_t` | `NOXTLS_CAMELLIA_OP_ENCRYPT` or `NOXTLS_CAMELLIA_OP_DECRYPT`, for the streaming interface |
| `NOXTLS_CAMELLIA_BLOCK_LENGTH` | 16. Block, IV and counter-block size in bytes. |
| `noxtls_camellia_context_t` | Streaming context. Caller-allocated, 84 bytes. Holds a copy of the raw key. Treat the fields as private. |

IV handling differs between the two interfaces. Every one-shot function accepts `NULL` for an all-zero IV or counter block. The streaming interface requires an IV for CTR, CFB and OFB and returns `NOXTLS_RETURN_INVALID_PARAM` without one; for CBC a `NULL` IV selects an all-zero IV.

### Streaming rules

1. Call `noxtls_camellia_init` once with the key, IV, key size, mode and direction.
2. Call `noxtls_camellia_update` for each chunk. CTR, CFB and OFB write exactly `input_len` bytes. ECB and CBC buffer up to 15 bytes and write whole blocks only, so give the output buffer `input_len + 15` bytes. Use separate input and output buffers.
3. Call `noxtls_camellia_final` once. ECB and CBC encryption write a last block if a partial block is buffered; the partial block is padded with zero bytes. ECB and CBC decryption fail with `NOXTLS_RETURN_INVALID_BLOCK_SIZE` if the total length was not a multiple of 16. On success `noxtls_camellia_final` wipes the context.
4. There is no free function. If you stop early, or `noxtls_camellia_final` returns an error, wipe the context with `noxtls_secure_zero`.

## Example

```c
/* Camellia: built-in self-test, then streaming Camellia-128-CBC over whole blocks fed in two chunks. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_camellia.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };
    /* Use a fresh random IV per message. Fixed here for the demo. */
    static const uint8_t iv[16] = {
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf };
    uint8_t msg[48];
    uint8_t cipher[48 + 15];          /* ECB and CBC update can write up to input_len + 15 bytes */
    uint8_t plain[48];
    noxtls_camellia_context_t ctx;
    uint32_t n = 0;
    uint32_t total = 0;

    if (noxtls_camellia_self_test() != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    for (size_t i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)i;
    }

    if (noxtls_camellia_init(&ctx, key, iv, NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_CBC, NOXTLS_CAMELLIA_OP_ENCRYPT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    /* 20 bytes in: one block out, 4 bytes stay buffered. */
    if (noxtls_camellia_update(&ctx, msg, 20U, cipher, &n) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    total = n;
    /* 28 more bytes complete the last two blocks. */
    if (noxtls_camellia_update(&ctx, &msg[20], 28U, &cipher[total], &n) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    total += n;
    /* Nothing is buffered, so final writes 0 bytes. It wipes the context. */
    if ((noxtls_camellia_final(&ctx, &cipher[total], &n) != NOXTLS_RETURN_SUCCESS) || (n != 0U) || (total != sizeof(msg))) {
        return 1;
    }

    if (noxtls_camellia_decrypt_cbc(key, cipher, total, iv, plain, NOXTLS_CAMELLIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(plain, msg, sizeof(msg)) != 0) {
        return 1;
    }
    printf("Camellia self-test and streaming CBC ok, %u bytes\n", (unsigned)total);
    return 0;
}
```

## Security notes

- Prefer AES for new designs. Use Camellia when a protocol, customer or regulator requires it.
- No mode on this page detects modification. Authenticate the IV and ciphertext with [HMAC](./hmac.md) and verify before you decrypt.
- Use a new unpredictable IV for every CBC message and a never-repeating counter block or IV for CTR, CFB and OFB. Do not rely on the all-zero default.
- Pass whole blocks to ECB and CBC and pad the data yourself (for example PKCS#7). The padding the library applies to a partial final block cannot be removed unambiguously.
- The software implementation uses S-box tables. With `NOXTLS_LEGACY_CIPHER_CONSTANT_TIME` set to 1 (the default unless you build with `NOXTLS_SIDECHANNEL_PROFILE=performance`) every table access scans the whole table, which removes cache-timing leaks at a large speed cost.

## See also

- [AES](./aes.md) for the equivalent AES interfaces
- [Encryption](./encryption.md) for the cipher overview

## API

### `noxtls_camellia_encrypt_data`

```c
noxtls_return_t noxtls_camellia_encrypt_data(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type, noxtls_camellia_mode_t mode);
```

Camellia Encrypt Data

**Parameters:**

- `key` (in): The key value.
- `data` (in): The data value.
- `data_len` (in): The data length value.
- `iv` (in): The iv value.
- `output` (out): The output value.
- `type` (in): The type value.
- `mode` (in): The mode value.

**Returns:** The return value.

### `noxtls_camellia_decrypt_data`

```c
noxtls_return_t noxtls_camellia_decrypt_data(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type, noxtls_camellia_mode_t mode);
```

Camellia Decrypt Data

**Parameters:**

- `key` (in): The key value.
- `data` (in): The data value.
- `data_len` (in): The data length value.
- `iv` (in): The iv value.
- `output` (out): The output value.
- `type` (in): The type value.
- `mode` (in): The mode value.

**Returns:** The return value.

### `noxtls_camellia_init`

```c
noxtls_return_t noxtls_camellia_init(noxtls_camellia_context_t *ctx, const uint8_t *key, const uint8_t *iv, noxtls_camellia_type_t type, noxtls_camellia_mode_t mode, noxtls_camellia_operation_t op);
```

Initialize the Camellia context.

**Parameters:**

- `ctx` (out): The context value.
- `key` (in): The key value.
- `iv` (in): The iv value.
- `type` (in): The type value.
- `mode` (in): The mode value.
- `op` (in): The operation value.

**Returns:** The return value.

### `noxtls_camellia_update`

```c
noxtls_return_t noxtls_camellia_update(noxtls_camellia_context_t *ctx, const uint8_t *input, uint32_t input_len, uint8_t *output, uint32_t *output_len);
```

Update the Camellia context.

**Parameters:**

- `ctx` (in): The context value.
- `input` (in): The input value.
- `input_len` (in): The input length value.
- `output` (out): The output value.
- `output_len` (out): The output length value.

**Returns:** The return value.

### `noxtls_camellia_final`

```c
noxtls_return_t noxtls_camellia_final(noxtls_camellia_context_t *ctx, uint8_t *output, uint32_t *output_len);
```

Finalize the Camellia context.

**Parameters:**

- `ctx` (in): The context value.
- `output` (out): The output value.
- `output_len` (out): The output length value.

**Returns:** The return value.

### `noxtls_camellia_self_test`

```c
noxtls_return_t noxtls_camellia_self_test(void);
```

Camellia Self Test (RFC 3713 Appendix A vectors)

**Returns:** The return value.

### `noxtls_camellia_encrypt_ecb`

```c
noxtls_return_t noxtls_camellia_encrypt_ecb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Camellia Encrypt in ECB Mode Electronic Codebook mode: Each block is encrypted independently. No IV is required or used.

**Parameters:**

- `key`: is a pointer to the encryption key
- `data`: is a pointer to the plaintext to be encrypted
- `data_len`: is the length of the plaintext in bytes
- `iv`: is not used (can be NULL)
- `output`: is the output buffer where the encrypted plaintext will be placed
- `type`: is the Camellia variant, 128, 192, 256

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_* on failure

### `noxtls_camellia_decrypt_ecb`

```c
noxtls_return_t noxtls_camellia_decrypt_ecb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Camellia Decrypt in ECB Mode

**Parameters:**

- `key`: is a pointer to the decryption key
- `data`: is a pointer to the ciphertext to be decrypted
- `data_len`: is the length of the ciphertext in bytes
- `iv`: is not used (can be NULL)
- `output`: is the output buffer where the decrypted ciphertext will be placed
- `type`: is the Camellia variant, 128, 192, 256

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_* on failure

### `noxtls_camellia_encrypt_cbc`

```c
noxtls_return_t noxtls_camellia_encrypt_cbc(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Camellia Encrypt in CBC Mode

### `noxtls_camellia_decrypt_cbc`

```c
noxtls_return_t noxtls_camellia_decrypt_cbc(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Camellia Decrypt in CBC Mode

### `noxtls_camellia_encrypt_ctr`

```c
noxtls_return_t noxtls_camellia_encrypt_ctr(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Camellia Encrypt in CTR Mode

### `noxtls_camellia_decrypt_ctr`

```c
noxtls_return_t noxtls_camellia_decrypt_ctr(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Camellia Decrypt in CTR Mode (same as encrypt: XOR with keystream)

### `noxtls_camellia_encrypt_cfb`

```c
noxtls_return_t noxtls_camellia_encrypt_cfb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Camellia Encrypt in CFB Mode

### `noxtls_camellia_decrypt_cfb`

```c
noxtls_return_t noxtls_camellia_decrypt_cfb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Camellia Decrypt in CFB Mode

### `noxtls_camellia_encrypt_ofb`

```c
noxtls_return_t noxtls_camellia_encrypt_ofb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Camellia Encrypt in OFB Mode Output Feedback mode: Generates a keystream by repeatedly encrypting the IV or previous keystream block, which is XORed with the plaintext.

**Parameters:**

- `key`: is a pointer to the encryption key
- `data`: is a pointer to the plaintext to be encrypted
- `data_len`: is the length of the plaintext in bytes
- `iv`: is the Initialization Vector (16 bytes). Required: NULL is rejected.
- `output`: is the output buffer where the encrypted plaintext will be placed
- `type`: is the Camellia variant, 128, 192, 256

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_camellia_decrypt_ofb`

```c
noxtls_return_t noxtls_camellia_decrypt_ofb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Camellia Decrypt in OFB Mode (same as encrypt: same keystream XOR with ciphertext)


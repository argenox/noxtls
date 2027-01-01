---
sidebar_position: 12
title: "ARIA"
description: "ARIA C API reference for NoxTLS: functions, parameters and return values."
---

# ARIA

ARIA is a 128-bit block cipher with 128, 192 and 256-bit keys (RFC 5794, the South Korean standard KS X 1213). TLS defines ARIA cipher suites in RFC 6209. This page covers the run-time mode dispatcher, the streaming interface, the raw block functions and the self-test. The one-shot functions for each mode are described here and, with a complete example each, on the per-mode pages.

## Modes of operation

| Page | Functions | Padding |
|---|---|---|
| [ARIA ECB](./aria_ecb.md) | `noxtls_aria_encrypt_ecb`, `noxtls_aria_decrypt_ecb` | Partial final block is filled, see the page. |
| [ARIA CBC](./aria_cbc.md) | `noxtls_aria_encrypt_cbc`, `noxtls_aria_decrypt_cbc` | Partial final block is zero-padded on encryption. |
| [ARIA CTR](./aria_ctr.md) | `noxtls_aria_encrypt_ctr`, `noxtls_aria_decrypt_ctr` | None. Any length. |
| [ARIA CFB](./aria_cfb.md) | `noxtls_aria_encrypt_cfb`, `noxtls_aria_decrypt_cfb` | None. Any length. |
| [ARIA OFB](./aria_ofb.md) | `noxtls_aria_encrypt_ofb`, `noxtls_aria_decrypt_ofb` | None. Any length. |

ARIA has no AEAD mode in NoxTLS. Add a MAC ([HMAC](./hmac.md)) to every mode, or use [AES GCM](./aes_gcm.md) or [ChaCha20-Poly1305](./chacha20_poly1305.md) when the protocol allows it.

## Header and build flags

```c
#include "noxtls_aria.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_ARIA` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Sizes and types

| Type or macro | Meaning |
|---|---|
| `noxtls_aria_type_t` | Key size selector: `NOXTLS_ARIA_128_BIT` (16-byte key), `NOXTLS_ARIA_192_BIT` (24 bytes), `NOXTLS_ARIA_256_BIT` (32 bytes). An unknown value returns `NOXTLS_RETURN_INVALID_KEY_SIZE`. |
| `noxtls_aria_mode_t` | `NOXTLS_ARIA_ECB`, `NOXTLS_ARIA_CBC`, `NOXTLS_ARIA_CTR`, `NOXTLS_ARIA_CFB`, `NOXTLS_ARIA_OFB` |
| `noxtls_aria_operation_t` | `NOXTLS_ARIA_OP_ENCRYPT` or `NOXTLS_ARIA_OP_DECRYPT`, for the streaming interface |
| `NOXTLS_ARIA_BLOCK_LENGTH` | 16. Block, IV and counter-block size in bytes. |
| `noxtls_aria_context_t` | Streaming context. Caller-allocated, 328 bytes. Holds the expanded key schedule, not the raw key. Treat the fields as private. |
| `noxtls_aria_key_t` | Expanded key schedule for the raw block functions. Caller-allocated, 280 bytes. |

IV handling differs between the two interfaces. The one-shot CTR, CFB and OFB functions require an IV and fail without one; one-shot CBC accepts `NULL` for an all-zero IV. The streaming interface requires an IV for CTR, CFB and OFB and returns `NOXTLS_RETURN_INVALID_PARAM` without one; for CBC a `NULL` IV selects an all-zero IV.

### Streaming rules

1. Call `noxtls_aria_init` once with the key, IV, key size, mode and direction.
2. Call `noxtls_aria_update` for each chunk. CTR, CFB and OFB write exactly `input_len` bytes. ECB and CBC buffer up to 15 bytes and write whole blocks only, so give the output buffer `input_len + 15` bytes. Use separate input and output buffers.
3. Call `noxtls_aria_final` once. ECB and CBC encryption write a last block if a partial block is buffered; the partial block is filled with bytes equal to the number of missing bytes, and block-aligned input gets no padding block. ECB and CBC decryption fail with `NOXTLS_RETURN_INVALID_BLOCK_SIZE` if the total length was not a multiple of 16. On success `noxtls_aria_final` wipes the context.
4. There is no free function. If you stop early, or `noxtls_aria_final` returns an error, wipe the context with `noxtls_secure_zero`.

## Example

```c
/* ARIA: built-in self-test, then streaming ARIA-128-CBC over whole blocks fed in two chunks. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aria.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    /* Use a fresh random IV per message. Fixed here for the demo. */
    static const uint8_t iv[16] = {
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf };
    uint8_t msg[48];
    uint8_t cipher[48 + 15];          /* ECB and CBC update can write up to input_len + 15 bytes */
    uint8_t plain[48];
    noxtls_aria_context_t ctx;
    uint32_t n = 0;
    uint32_t total = 0;

    if (noxtls_aria_self_test() != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    for (size_t i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)i;
    }

    if (noxtls_aria_init(&ctx, key, iv, NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_CBC, NOXTLS_ARIA_OP_ENCRYPT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    /* 20 bytes in: one block out, 4 bytes stay buffered. */
    if (noxtls_aria_update(&ctx, msg, 20U, cipher, &n) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    total = n;
    /* 28 more bytes complete the last two blocks. */
    if (noxtls_aria_update(&ctx, &msg[20], 28U, &cipher[total], &n) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    total += n;
    /* Nothing is buffered, so final writes 0 bytes. It wipes the context. */
    if ((noxtls_aria_final(&ctx, &cipher[total], &n) != NOXTLS_RETURN_SUCCESS) || (n != 0U) || (total != sizeof(msg))) {
        return 1;
    }

    if (noxtls_aria_decrypt_cbc(key, cipher, total, iv, plain, NOXTLS_ARIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(plain, msg, sizeof(msg)) != 0) {
        return 1;
    }
    printf("ARIA self-test and streaming CBC ok, %u bytes\n", (unsigned)total);
    return 0;
}
```

## Security notes

- Prefer AES for new designs. Use ARIA when a protocol, customer or regulator requires it.
- No mode on this page detects modification. Authenticate the IV and ciphertext with [HMAC](./hmac.md) and verify before you decrypt.
- Use a new unpredictable IV for every CBC message and a never-repeating counter block or IV for CTR, CFB and OFB. Do not rely on the all-zero default.
- Pass whole blocks to ECB and CBC and pad the data yourself (for example PKCS#7). The padding the library applies to a partial final block cannot be removed unambiguously.
- The software implementation uses S-box tables. With `NOXTLS_LEGACY_CIPHER_CONSTANT_TIME` set to 1 (the default unless you build with `NOXTLS_SIDECHANNEL_PROFILE=performance`) every table access scans the whole table, which removes cache-timing leaks at a large speed cost.

## See also

- [AES](./aes.md) for the equivalent AES interfaces
- [Encryption](./encryption.md) for the cipher overview

## API

### `noxtls_aria_set_encrypt_key`

```c
noxtls_return_t noxtls_aria_set_encrypt_key(const uint8_t *user_key, noxtls_aria_type_t key_type, noxtls_aria_key_t *key);
```

Set ARIA encryption key

**Parameters:**

- `user_key` (in): The user key value.
- `key_type` (in): The key type value.
- `key` (out): The key value.

**Returns:** The return value.

### `noxtls_aria_set_decrypt_key`

```c
noxtls_return_t noxtls_aria_set_decrypt_key(const uint8_t *user_key, noxtls_aria_type_t key_type, noxtls_aria_key_t *key);
```

Set ARIA decryption key

**Parameters:**

- `user_key` (in): The user key value.
- `key_type` (in): The key type value.
- `key` (out): The key value.

**Returns:** The return value.

### `noxtls_aria_encrypt_block`

```c
void noxtls_aria_encrypt_block(const noxtls_aria_key_t *key, const uint8_t *in, uint8_t *out);
```

ARIA block encryption

**Parameters:**

- `key` (in): The key value.
- `in` (in): The in value.
- `out` (out): The out value.

**Returns:** void

### `noxtls_aria_decrypt_block`

```c
void noxtls_aria_decrypt_block(const noxtls_aria_key_t *key, const uint8_t *in, uint8_t *out);
```

ARIA block decryption

**Parameters:**

- `key` (in): The key value.
- `in` (in): The in value.
- `out` (out): The out value.

**Returns:** void

### `noxtls_aria_encrypt_data`

```c
noxtls_return_t noxtls_aria_encrypt_data(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type, noxtls_aria_mode_t mode);
```

ARIA Encrypt Data

**Parameters:**

- `key` (in): The key value.
- `data` (in): The data value.
- `data_len` (in): The data length value.
- `iv` (in): The iv value.
- `output` (out): The output value.
- `type` (in): The type value.
- `mode` (in): The mode value.

**Returns:** The return value.

**Note:** The data length must be a multiple of the block size.

**Note:** The data length must be greater than 0.

**Note:** The data length must be less than the block size.

**Note:** The data length must be less than the data length.

**Note:** The data length must be less than the data length.

**Note:** The data length must be less than the data length.

### `noxtls_aria_decrypt_data`

```c
noxtls_return_t noxtls_aria_decrypt_data(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type, noxtls_aria_mode_t mode);
```

ARIA Decrypt Data

**Parameters:**

- `key` (in): The key value.
- `data` (in): The data value.
- `data_len` (in): The data length value.
- `iv` (in): The iv value.
- `output` (out): The output value.
- `type` (in): The type value.
- `mode` (in): The mode value.

**Returns:** The return value.

**Note:** The data length must be a multiple of the block size.

**Note:** The data length must be greater than 0.

**Note:** The data length must be less than the block size.

**Note:** The data length must be less than the data length.

**Note:** The data length must be less than the data length.

### `noxtls_aria_init`

```c
noxtls_return_t noxtls_aria_init(noxtls_aria_context_t *ctx, const uint8_t *key, const uint8_t *iv, noxtls_aria_type_t type, noxtls_aria_mode_t mode, noxtls_aria_operation_t op);
```

The ARIA init.

**Parameters:**

- `ctx` (in): The ctx value.
- `key` (in): The key value.
- `iv` (in): The iv value.
- `type` (in): The type value.
- `mode` (in): The mode value.
- `op` (in): The op value.

**Returns:** The return value.

### `noxtls_aria_update`

```c
noxtls_return_t noxtls_aria_update(noxtls_aria_context_t *ctx, const uint8_t *input, uint32_t input_len, uint8_t *output, uint32_t *output_len);
```

The ARIA update.

**Parameters:**

- `ctx` (in): The ctx value.
- `input` (in): The input value.
- `input_len` (in): The input length value.
- `output` (out): The output value.
- `output_len` (out): The output length value.

**Returns:** The return value.

### `noxtls_aria_final`

```c
noxtls_return_t noxtls_aria_final(noxtls_aria_context_t *ctx, uint8_t *output, uint32_t *output_len);
```

The ARIA final.

**Parameters:**

- `ctx` (in): The ctx value.
- `output` (out): The output value.
- `output_len` (out): The output length value.

**Returns:** The return value.

### `noxtls_aria_self_test`

```c
noxtls_return_t noxtls_aria_self_test(void);
```

ARIA Self Test

**Returns:** result code

### `noxtls_aria_encrypt_ecb`

```c
noxtls_return_t noxtls_aria_encrypt_ecb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

ARIA Encrypt in ECB Mode

### `noxtls_aria_decrypt_ecb`

```c
noxtls_return_t noxtls_aria_decrypt_ecb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

ARIA Decrypt in ECB Mode

### `noxtls_aria_encrypt_cbc`

```c
noxtls_return_t noxtls_aria_encrypt_cbc(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

ARIA Encrypt in CBC Mode

### `noxtls_aria_decrypt_cbc`

```c
noxtls_return_t noxtls_aria_decrypt_cbc(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

ARIA Decrypt in CBC Mode

### `noxtls_aria_encrypt_ctr`

```c
noxtls_return_t noxtls_aria_encrypt_ctr(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

ARIA Encrypt/Decrypt in CTR Mode

### `noxtls_aria_decrypt_ctr`

```c
noxtls_return_t noxtls_aria_decrypt_ctr(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

ARIA Decrypt in CTR Mode (same as encrypt)

### `noxtls_aria_encrypt_cfb`

```c
noxtls_return_t noxtls_aria_encrypt_cfb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

ARIA Encrypt in CFB Mode

### `noxtls_aria_decrypt_cfb`

```c
noxtls_return_t noxtls_aria_decrypt_cfb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

ARIA Decrypt in CFB Mode

### `noxtls_aria_encrypt_ofb`

```c
noxtls_return_t noxtls_aria_encrypt_ofb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

ARIA Encrypt/Decrypt in OFB Mode

### `noxtls_aria_decrypt_ofb`

```c
noxtls_return_t noxtls_aria_decrypt_ofb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

ARIA Decrypt in OFB Mode (same as encrypt)


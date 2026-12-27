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

Encrypt a buffer with Camellia in the mode selected at run time.

Dispatches to noxtls_camellia_encrypt_ecb, noxtls_camellia_encrypt_cbc, noxtls_camellia_encrypt_ctr, noxtls_camellia_encrypt_cfb or noxtls_camellia_encrypt_ofb. Length, padding, IV and aliasing rules are those of the selected function.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Input, data_len bytes.
- `data_len` (in): Input length in bytes.
- `iv` (in): 16-byte IV or initial counter block, as the mode requires. Ignored for ECB.
- `output` (out): Caller-allocated output buffer, sized as the selected mode requires.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.
- `mode` (in): NOXTLS_CAMELLIA_ECB, NOXTLS_CAMELLIA_CBC, NOXTLS_CAMELLIA_CTR, NOXTLS_CAMELLIA_CFB or NOXTLS_CAMELLIA_OFB.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_MODE for an unknown mode. Otherwise the error of the selected mode function.

### `noxtls_camellia_decrypt_data`

```c
noxtls_return_t noxtls_camellia_decrypt_data(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type, noxtls_camellia_mode_t mode);
```

Decrypt a buffer with Camellia in the mode selected at run time.

Dispatches to noxtls_camellia_decrypt_ecb, noxtls_camellia_decrypt_cbc, noxtls_camellia_decrypt_ctr, noxtls_camellia_decrypt_cfb or noxtls_camellia_decrypt_ofb. Length, padding, IV and aliasing rules are those of the selected function.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Input, data_len bytes.
- `data_len` (in): Input length in bytes.
- `iv` (in): 16-byte IV or initial counter block, as the mode requires. Ignored for ECB.
- `output` (out): Caller-allocated output buffer, sized as the selected mode requires.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.
- `mode` (in): NOXTLS_CAMELLIA_ECB, NOXTLS_CAMELLIA_CBC, NOXTLS_CAMELLIA_CTR, NOXTLS_CAMELLIA_CFB or NOXTLS_CAMELLIA_OFB.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_MODE for an unknown mode. Otherwise the error of the selected mode function.

### `noxtls_camellia_init`

```c
noxtls_return_t noxtls_camellia_init(noxtls_camellia_context_t *ctx, const uint8_t *key, const uint8_t *iv, noxtls_camellia_type_t type, noxtls_camellia_mode_t mode, noxtls_camellia_operation_t op);
```

Initialize a streaming Camellia context for ECB, CBC, CTR, CFB or OFB.

The context is zeroed first. The raw key is copied into ctx. The IV is copied, so the caller's buffers can be released after the call.

**Parameters:**

- `ctx` (out): Caller-allocated context. Holds key material until noxtls_camellia_final wipes it. If you abandon the operation, wipe ctx with noxtls_secure_zero. One context serves one operation and must not be shared between threads.
- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.
- `iv` (in): 16-byte IV or initial counter block. Required for CTR, CFB and OFB. For CBC, NULL selects an all-zero IV. Ignored for ECB.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.
- `mode` (in): NOXTLS_CAMELLIA_ECB, NOXTLS_CAMELLIA_CBC, NOXTLS_CAMELLIA_CTR, NOXTLS_CAMELLIA_CFB or NOXTLS_CAMELLIA_OFB.
- `op` (in): NOXTLS_CAMELLIA_OP_ENCRYPT or NOXTLS_CAMELLIA_OP_DECRYPT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type. NOXTLS_RETURN_INVALID_PARAM if iv is NULL for CTR, CFB or OFB. NOXTLS_RETURN_INVALID_MODE for an unknown mode.

### `noxtls_camellia_update`

```c
noxtls_return_t noxtls_camellia_update(noxtls_camellia_context_t *ctx, const uint8_t *input, uint32_t input_len, uint8_t *output, uint32_t *output_len);
```

Feed data through a streaming Camellia context.

CTR, CFB and OFB write exactly input_len bytes. ECB and CBC buffer up to 15 bytes internally and write only complete 16-byte blocks, so a call can write up to 15 bytes more than input_len, or fewer. Size the output buffer as input_len + 15 for ECB and CBC.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_camellia_init.
- `input` (in): Input bytes. May be NULL only when input_len is 0.
- `input_len` (in): Input length in bytes.
- `output` (out): Caller-allocated output buffer: input_len bytes for CTR, CFB and OFB, input_len + 15 bytes for ECB and CBC. Use a buffer separate from input.
- `output_len` (out): Receives the number of bytes written to output.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or output_len is NULL, or input or output is NULL with input_len greater than 0. NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. NOXTLS_RETURN_INVALID_MODE if the context holds an unknown mode. NOXTLS_RETURN_FAILED if the block cipher fails.

### `noxtls_camellia_final`

```c
noxtls_return_t noxtls_camellia_final(noxtls_camellia_context_t *ctx, uint8_t *output, uint32_t *output_len);
```

Finish a streaming Camellia operation and wipe the context.

CTR, CFB and OFB write nothing. ECB and CBC encryption write one final block if a partial block is buffered; the partial block is padded with zero bytes. ECB and CBC decryption fail if the total ciphertext length was not a multiple of 16. On success the context is wiped; call noxtls_camellia_init again before reuse. On an error return the context is not wiped: wipe it with noxtls_secure_zero.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_camellia_init.
- `output` (out): Caller-allocated buffer of at least 16 bytes for the final block. May be NULL when no partial block is pending.
- `output_len` (out): Receives 0 or 16: the number of bytes written to output.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or output_len is NULL, or output is NULL while a final block is pending. NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. NOXTLS_RETURN_INVALID_BLOCK_SIZE when decrypting ECB or CBC input that is not a whole number of blocks. NOXTLS_RETURN_INVALID_MODE if the context holds an unknown mode. NOXTLS_RETURN_FAILED if the block cipher fails.

### `noxtls_camellia_self_test`

```c
noxtls_return_t noxtls_camellia_self_test(void);
```

Run the Camellia known-answer self-test (RFC 3713 test vectors).

**Returns:** NOXTLS_RETURN_SUCCESS if every vector matches. NOXTLS_RETURN_FAILED otherwise.

### `noxtls_camellia_encrypt_ecb`

```c
noxtls_return_t noxtls_camellia_encrypt_ecb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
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
noxtls_return_t noxtls_camellia_decrypt_ecb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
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

### `noxtls_camellia_encrypt_cbc`

```c
noxtls_return_t noxtls_camellia_encrypt_cbc(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Encrypt with Camellia-CBC.

If data_len is not a multiple of 16, the final partial block is padded with zero bytes and one full ciphertext block is written for it. The padding length is not recorded: apply an unambiguous padding yourself and pass whole blocks when the receiver must recover the exact length. On a block cipher failure the output is zeroed.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV. Must be unpredictable and unique per message under one key. NULL selects an all-zero IV, which is only acceptable for single-use keys and test vectors.
- `output` (out): Caller-allocated buffer of data_len rounded up to a multiple of 16 bytes. May be exactly data when data_len is a multiple of 16.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is within 15 bytes of UINT32_MAX. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_camellia_decrypt_cbc`

```c
noxtls_return_t noxtls_camellia_decrypt_cbc(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Decrypt with Camellia-CBC.

No padding is removed: the caller strips and validates padding. CBC gives no integrity protection, so authenticate the ciphertext before decrypting. On a block cipher failure the output is zeroed.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV used for encryption. NULL selects an all-zero IV.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_camellia_encrypt_ctr`

```c
noxtls_return_t noxtls_camellia_encrypt_ctr(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Encrypt with Camellia-CTR.

The 16-byte counter block is incremented as one 128-bit big-endian integer after each block. Any length is accepted and no padding is used. On a block cipher failure the output is zeroed.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte initial counter block. A (key, counter block) pair must never be reused. NULL selects an all-zero counter block, which is only acceptable for single-use keys.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_camellia_decrypt_ctr`

```c
noxtls_return_t noxtls_camellia_decrypt_ctr(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Decrypt with Camellia-CTR.

CTR is its own inverse: this function calls noxtls_camellia_encrypt_ctr with the same arguments.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte initial counter block used for encryption.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_camellia_encrypt_cfb`

```c
noxtls_return_t noxtls_camellia_encrypt_cfb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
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
noxtls_return_t noxtls_camellia_decrypt_cfb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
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

### `noxtls_camellia_encrypt_ofb`

```c
noxtls_return_t noxtls_camellia_encrypt_ofb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Encrypt with Camellia-OFB.

Any length is accepted and no padding is used. On a block cipher failure the output is zeroed.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV. Must be unique per message under one key. NULL selects an all-zero IV, which is only acceptable for single-use keys and test vectors.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_camellia_decrypt_ofb`

```c
noxtls_return_t noxtls_camellia_decrypt_ofb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_camellia_type_t type);
```

Decrypt with Camellia-OFB.

OFB is its own inverse: this function calls noxtls_camellia_encrypt_ofb with the same arguments.

**Parameters:**

- `key` (in): Camellia key: 16, 24 or 32 bytes for NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV used for encryption.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_192_BIT or NOXTLS_CAMELLIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.


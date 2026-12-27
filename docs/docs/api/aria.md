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

Expand an ARIA key into an encryption key schedule (RFC 5794 section 2.2).

**Parameters:**

- `user_key` (in): ARIA key: 16, 24 or 32 bytes as selected by key_type. Not retained.
- `key_type` (in): NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.
- `key` (out): Caller-allocated schedule. Holds key material: wipe it with noxtls_secure_zero after use.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if user_key or key is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown key_type.

### `noxtls_aria_set_decrypt_key`

```c
noxtls_return_t noxtls_aria_set_decrypt_key(const uint8_t *user_key, noxtls_aria_type_t key_type, noxtls_aria_key_t *key);
```

Expand an ARIA key into a decryption key schedule for noxtls_aria_decrypt_block.

**Parameters:**

- `user_key` (in): ARIA key: 16, 24 or 32 bytes as selected by key_type. Not retained.
- `key_type` (in): NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.
- `key` (out): Caller-allocated schedule. Holds key material: wipe it with noxtls_secure_zero after use.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if user_key or key is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown key_type.

### `noxtls_aria_encrypt_block`

```c
void noxtls_aria_encrypt_block(const noxtls_aria_key_t *key, const uint8_t *in, uint8_t *out);
```

Encrypt one 16-byte block with an expanded ARIA encryption schedule.

Raw block primitive. Returns without writing if any pointer is NULL.

**Parameters:**

- `key` (in): Schedule from noxtls_aria_set_encrypt_key.
- `in` (in): Input block, 16 bytes.
- `out` (out): Output block, 16 bytes. May be exactly in.

### `noxtls_aria_decrypt_block`

```c
void noxtls_aria_decrypt_block(const noxtls_aria_key_t *key, const uint8_t *in, uint8_t *out);
```

Decrypt one 16-byte block with an expanded ARIA decryption schedule.

Raw block primitive. Returns without writing if any pointer is NULL.

**Parameters:**

- `key` (in): Schedule from noxtls_aria_set_decrypt_key.
- `in` (in): Input block, 16 bytes.
- `out` (out): Output block, 16 bytes. May be exactly in.

### `noxtls_aria_encrypt_data`

```c
noxtls_return_t noxtls_aria_encrypt_data(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type, noxtls_aria_mode_t mode);
```

Encrypt a buffer with ARIA in the mode selected at run time.

Dispatches to noxtls_aria_encrypt_ecb, noxtls_aria_encrypt_cbc, noxtls_aria_encrypt_ctr, noxtls_aria_encrypt_cfb or noxtls_aria_encrypt_ofb. Length, padding, IV and aliasing rules are those of the selected function.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Input, data_len bytes.
- `data_len` (in): Input length in bytes.
- `iv` (in): 16-byte IV or initial counter block, as the mode requires. Ignored for ECB.
- `output` (out): Caller-allocated output buffer, sized as the selected mode requires.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.
- `mode` (in): NOXTLS_ARIA_ECB, NOXTLS_ARIA_CBC, NOXTLS_ARIA_CTR, NOXTLS_ARIA_CFB or NOXTLS_ARIA_OFB.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_MODE for an unknown mode. Otherwise the error of the selected mode function.

### `noxtls_aria_decrypt_data`

```c
noxtls_return_t noxtls_aria_decrypt_data(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type, noxtls_aria_mode_t mode);
```

Decrypt a buffer with ARIA in the mode selected at run time.

Dispatches to noxtls_aria_decrypt_ecb, noxtls_aria_decrypt_cbc, noxtls_aria_decrypt_ctr, noxtls_aria_decrypt_cfb or noxtls_aria_decrypt_ofb. Length, padding, IV and aliasing rules are those of the selected function.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Input, data_len bytes.
- `data_len` (in): Input length in bytes.
- `iv` (in): 16-byte IV or initial counter block, as the mode requires. Ignored for ECB.
- `output` (out): Caller-allocated output buffer, sized as the selected mode requires.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.
- `mode` (in): NOXTLS_ARIA_ECB, NOXTLS_ARIA_CBC, NOXTLS_ARIA_CTR, NOXTLS_ARIA_CFB or NOXTLS_ARIA_OFB.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_MODE for an unknown mode. Otherwise the error of the selected mode function.

### `noxtls_aria_init`

```c
noxtls_return_t noxtls_aria_init(noxtls_aria_context_t *ctx, const uint8_t *key, const uint8_t *iv, noxtls_aria_type_t type, noxtls_aria_mode_t mode, noxtls_aria_operation_t op);
```

Initialize a streaming ARIA context for ECB, CBC, CTR, CFB or OFB.

The context is zeroed first. The key is expanded into ctx; the raw key is not stored. The IV is copied, so the caller's buffers can be released after the call.

**Parameters:**

- `ctx` (out): Caller-allocated context. Holds key material until noxtls_aria_final wipes it. If you abandon the operation, wipe ctx with noxtls_secure_zero. One context serves one operation and must not be shared between threads.
- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.
- `iv` (in): 16-byte IV or initial counter block. Required for CTR, CFB and OFB. For CBC, NULL selects an all-zero IV. Ignored for ECB.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.
- `mode` (in): NOXTLS_ARIA_ECB, NOXTLS_ARIA_CBC, NOXTLS_ARIA_CTR, NOXTLS_ARIA_CFB or NOXTLS_ARIA_OFB.
- `op` (in): NOXTLS_ARIA_OP_ENCRYPT or NOXTLS_ARIA_OP_DECRYPT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type. NOXTLS_RETURN_INVALID_PARAM if iv is NULL for CTR, CFB or OFB. NOXTLS_RETURN_INVALID_MODE for an unknown mode.

### `noxtls_aria_update`

```c
noxtls_return_t noxtls_aria_update(noxtls_aria_context_t *ctx, const uint8_t *input, uint32_t input_len, uint8_t *output, uint32_t *output_len);
```

Feed data through a streaming ARIA context.

CTR, CFB and OFB write exactly input_len bytes. ECB and CBC buffer up to 15 bytes internally and write only complete 16-byte blocks, so a call can write up to 15 bytes more than input_len, or fewer. Size the output buffer as input_len + 15 for ECB and CBC.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_aria_init.
- `input` (in): Input bytes. May be NULL only when input_len is 0.
- `input_len` (in): Input length in bytes.
- `output` (out): Caller-allocated output buffer: input_len bytes for CTR, CFB and OFB, input_len + 15 bytes for ECB and CBC. Use a buffer separate from input.
- `output_len` (out): Receives the number of bytes written to output.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or output_len is NULL, or input or output is NULL with input_len greater than 0. NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. NOXTLS_RETURN_INVALID_MODE if the context holds an unknown mode.

### `noxtls_aria_final`

```c
noxtls_return_t noxtls_aria_final(noxtls_aria_context_t *ctx, uint8_t *output, uint32_t *output_len);
```

Finish a streaming ARIA operation and wipe the context.

CTR, CFB and OFB write nothing. ECB and CBC encryption write one final block if a partial block is buffered; the partial block is filled with bytes equal to the number of missing bytes (no padding block is added to block-aligned input). ECB and CBC decryption fail if the total ciphertext length was not a multiple of 16. On success the context is wiped; call noxtls_aria_init again before reuse. On an error return the context is not wiped: wipe it with noxtls_secure_zero.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_aria_init.
- `output` (out): Caller-allocated buffer of at least 16 bytes for the final block. May be NULL when no partial block is pending.
- `output_len` (out): Receives 0 or 16: the number of bytes written to output.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or output_len is NULL, or output is NULL while a final block is pending. NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. NOXTLS_RETURN_INVALID_BLOCK_SIZE when decrypting ECB or CBC input that is not a whole number of blocks. NOXTLS_RETURN_INVALID_MODE if the context holds an unknown mode.

### `noxtls_aria_self_test`

```c
noxtls_return_t noxtls_aria_self_test(void);
```

Run the ARIA known-answer self-test (RFC 5794 test vectors).

**Returns:** NOXTLS_RETURN_SUCCESS if every vector matches. NOXTLS_RETURN_FAILED otherwise.

### `noxtls_aria_encrypt_ecb`

```c
noxtls_return_t noxtls_aria_encrypt_ecb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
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
noxtls_return_t noxtls_aria_decrypt_ecb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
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

### `noxtls_aria_encrypt_cbc`

```c
noxtls_return_t noxtls_aria_encrypt_cbc(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

Encrypt with ARIA-CBC.

If data_len is not a multiple of 16, the final partial block is padded with zero bytes and one full ciphertext block is written for it. The padding length is not recorded: apply an unambiguous padding yourself and pass whole blocks when the receiver must recover the exact length.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV. Must be unpredictable and unique per message under one key. NULL selects an all-zero IV, which is only acceptable for single-use keys and test vectors.
- `output` (out): Caller-allocated buffer of data_len rounded up to a multiple of 16 bytes. May be exactly data when data_len is a multiple of 16.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is within 15 bytes of UINT32_MAX. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aria_decrypt_cbc`

```c
noxtls_return_t noxtls_aria_decrypt_cbc(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

Decrypt with ARIA-CBC.

No padding is removed: the caller strips and validates padding. CBC gives no integrity protection, so authenticate the ciphertext before decrypting.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV used for encryption. NULL selects an all-zero IV.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aria_encrypt_ctr`

```c
noxtls_return_t noxtls_aria_encrypt_ctr(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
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
noxtls_return_t noxtls_aria_decrypt_ctr(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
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

### `noxtls_aria_encrypt_cfb`

```c
noxtls_return_t noxtls_aria_encrypt_cfb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

Encrypt with ARIA-CFB128 (128-bit feedback).

Any length is accepted and no padding is used.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV. Required. Must be unique per message under one key.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data, output or iv is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aria_decrypt_cfb`

```c
noxtls_return_t noxtls_aria_decrypt_cfb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

Decrypt with ARIA-CFB128 (128-bit feedback).

Inverse of noxtls_aria_encrypt_cfb.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV used for encryption. Required.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data, output or iv is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aria_encrypt_ofb`

```c
noxtls_return_t noxtls_aria_encrypt_ofb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

Encrypt with ARIA-OFB.

Any length is accepted and no padding is used.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV. Required. Must be unique per message under one key.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data, output or iv is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aria_decrypt_ofb`

```c
noxtls_return_t noxtls_aria_decrypt_ofb(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aria_type_t type);
```

Decrypt with ARIA-OFB.

OFB is its own inverse: this function calls noxtls_aria_encrypt_ofb with the same arguments.

**Parameters:**

- `key` (in): ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV used for encryption.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in place). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data, output or iv is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.


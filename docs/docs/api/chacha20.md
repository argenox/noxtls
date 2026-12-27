---
sidebar_position: 15
title: "ChaCha20"
description: "ChaCha20 C API reference for NoxTLS: functions, parameters and return values."
---

# ChaCha20

ChaCha20 (RFC 8439) is a stream cipher with a 256-bit key, a 96-bit nonce and a 32-bit block counter. It XORs a keystream with the data, so encryption and decryption are the same operation and there is no padding. It is fast in plain software and needs no tables, which makes it a good fit for microcontrollers without AES hardware.

ChaCha20 on its own gives no integrity protection. For almost every use, call the AEAD on the [ChaCha20-Poly1305](./chacha20_poly1305.md) page instead.

## Header and build flags

```c
#include "noxtls_chacha20.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_CHACHA20_POLY1305` (default ON). ChaCha20 has no separate switch. |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Sizes and types

| Item | Size |
|---|---|
| Key | `NOXTLS_CHACHA20_KEY_SIZE` = 32 bytes |
| Nonce | `NOXTLS_CHACHA20_NONCE_SIZE` = 12 bytes |
| Block counter | 32 bits. The `counter` parameter is a `uint64_t`, and values above `UINT32_MAX` return `NOXTLS_RETURN_INVALID_PARAM`. |
| Keystream block | `NOXTLS_CHACHA20_BLOCK_SIZE` = 64 bytes |
| Maximum data per (key, nonce) | 2^32 blocks of 64 bytes (256 GiB) from counter 0. When the counter would wrap, the call fails and the output is zeroed. |
| `noxtls_chacha20_context_t` | Streaming context. Caller-allocated, 132 bytes. Holds the key. |
| Output | Same length as the input. May be the input buffer (in place). |

`noxtls_chacha20_encrypt` and `noxtls_chacha20_decrypt` are one-shot and wipe their internal context. With the streaming pair `noxtls_chacha20_init` and `noxtls_chacha20_process`, you own the context: wipe it with `noxtls_secure_zero` when the stream ends. There is no final or free function.

## Example

```c
/* ChaCha20: RFC 8439 section 2.4.2 vector (first 16 ciphertext bytes), then chunked streaming. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_chacha20.h"
#include "noxtls_memory.h"

int main(void)
{
    static const uint8_t nonce[NOXTLS_CHACHA20_NONCE_SIZE] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t msg[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
        "sunscreen would be it.";
    static const uint8_t expected_start[16] = {
        0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80,
        0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81 };
    uint8_t key[NOXTLS_CHACHA20_KEY_SIZE];
    uint8_t cipher[sizeof(msg) - 1U];
    uint8_t plain[sizeof(msg) - 1U];
    uint32_t len = (uint32_t)sizeof(msg) - 1U;
    noxtls_chacha20_context_t ctx;

    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)i;
    }

    /* One-shot, block counter starting at 1 as in the RFC example. */
    if (noxtls_chacha20_encrypt(key, nonce, 1U, msg, len, cipher) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(cipher, expected_start, sizeof(expected_start)) != 0) {
        return 1;
    }

    /* Streaming decrypt in two chunks with the same key, nonce and counter. */
    if (noxtls_chacha20_init(&ctx, key, nonce, 1U) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if ((noxtls_chacha20_process(&ctx, cipher, plain, 50U) != NOXTLS_RETURN_SUCCESS) ||
        (noxtls_chacha20_process(&ctx, &cipher[50], &plain[50], len - 50U) != NOXTLS_RETURN_SUCCESS)) {
        noxtls_secure_zero(&ctx, sizeof(ctx));
        return 1;
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));      /* the context holds the key */

    if (memcmp(plain, msg, len) != 0) {
        return 1;
    }
    printf("ChaCha20 ok, %u bytes\n", (unsigned)len);
    return 0;
}
```

## Security notes

- A (key, nonce) pair must never be reused with an overlapping counter range. Reuse reveals the XOR of the plaintexts.
- Use a message counter as the nonce when you can. A random 96-bit nonce is acceptable for a limited number of messages per key.
- ChaCha20 does not detect modification. Flipping a ciphertext bit flips the same plaintext bit. Use [ChaCha20-Poly1305](./chacha20_poly1305.md), or authenticate the nonce and ciphertext with [HMAC](./hmac.md).
- RFC 8439 AEAD reserves block counter 0 for the Poly1305 key and starts the payload at 1. Follow that layout only if you are building a compatible AEAD yourself.

## See also

- [ChaCha20-Poly1305](./chacha20_poly1305.md)
- [DRBG](./drbg.md) to generate keys and nonces

## API

### `noxtls_chacha20_init`

```c
noxtls_return_t noxtls_chacha20_init(noxtls_chacha20_context_t *ctx, const uint8_t *key, const uint8_t *nonce, uint64_t counter);
```

Initialize a ChaCha20 stream context (RFC 8439 layout: 256-bit key, 96-bit nonce, 32-bit block counter).

Key, nonce and counter are loaded into the context state; the caller's buffers can be released after the call. The context holds key material: wipe it with noxtls_secure_zero when the stream is finished.

**Parameters:**

- `ctx` (out): Caller-allocated context.
- `key` (in): 32-byte (256-bit) key. Copied into ctx.
- `nonce` (in): 12-byte nonce. Must never repeat under the same key.
- `counter` (in): Initial block counter, 0 to UINT32_MAX. Use 0 for a plain stream. RFC 8439 AEAD uses 1 for the payload because block 0 derives the Poly1305 key.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx, key or nonce is NULL. NOXTLS_RETURN_INVALID_PARAM if counter exceeds UINT32_MAX.

### `noxtls_chacha20_process`

```c
noxtls_return_t noxtls_chacha20_process(noxtls_chacha20_context_t *ctx, const uint8_t *input, uint8_t *output, uint32_t input_len);
```

Encrypt or decrypt data by XOR with the ChaCha20 keystream.

Encryption and decryption are the same operation. Calls can be chained with chunks of any size; the keystream position is kept in ctx. One (key, nonce) pair yields at most 2^32 blocks (256 GiB); when the block counter wraps, the call fails and output is zeroed.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_chacha20_init.
- `input` (in): Input bytes, input_len bytes. Must not be NULL.
- `output` (out): Caller-allocated buffer of input_len bytes. May be exactly input (in place).
- `input_len` (in): Length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx, input or output is NULL. NOXTLS_RETURN_INVALID_PARAM if the 32-bit block counter is exhausted.

### `noxtls_chacha20_encrypt`

```c
noxtls_return_t noxtls_chacha20_encrypt(const uint8_t *key, const uint8_t *nonce, uint64_t counter, const uint8_t *input, uint32_t input_len, uint8_t *output);
```

Encrypt a buffer with ChaCha20 in one call.

Runs noxtls_chacha20_init and noxtls_chacha20_process on a stack context and wipes it. ChaCha20 alone gives no integrity protection: use noxtls_chacha20_poly1305_encrypt unless you authenticate the ciphertext separately.

**Parameters:**

- `key` (in): 32-byte (256-bit) key. Not retained.
- `nonce` (in): 12-byte nonce. Must never repeat under the same key.
- `counter` (in): Initial block counter, 0 to UINT32_MAX.
- `input` (in): Plaintext, input_len bytes. Must not be NULL.
- `input_len` (in): Plaintext length in bytes.
- `output` (out): Caller-allocated buffer of input_len bytes. May be exactly input (in place).

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, nonce, input or output is NULL. NOXTLS_RETURN_INVALID_PARAM if counter exceeds UINT32_MAX or the block counter is exhausted.

### `noxtls_chacha20_decrypt`

```c
noxtls_return_t noxtls_chacha20_decrypt(const uint8_t *key, const uint8_t *nonce, uint64_t counter, const uint8_t *input, uint32_t input_len, uint8_t *output);
```

Decrypt a buffer with ChaCha20 in one call.

Identical to noxtls_chacha20_encrypt: the stream cipher is its own inverse.

**Parameters:**

- `key` (in): 32-byte (256-bit) key. Not retained.
- `nonce` (in): 12-byte nonce used for encryption.
- `counter` (in): Initial block counter used for encryption.
- `input` (in): Ciphertext, input_len bytes. Must not be NULL.
- `input_len` (in): Ciphertext length in bytes.
- `output` (out): Caller-allocated buffer of input_len bytes. May be exactly input (in place).

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, nonce, input or output is NULL. NOXTLS_RETURN_INVALID_PARAM if counter exceeds UINT32_MAX or the block counter is exhausted.

### `noxtls_chacha20_self_test`

```c
noxtls_return_t noxtls_chacha20_self_test(void);
```

Run the ChaCha20 known-answer self-test (RFC 7539 / RFC 8439 vectors).

**Returns:** NOXTLS_RETURN_SUCCESS if every vector matches. NOXTLS_RETURN_FAILED otherwise.


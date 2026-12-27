---
sidebar_position: 16
title: "RC4"
description: "RC4 stream cipher functions in NoxTLS for reading and writing legacy data formats, with sizes, return codes and a complete example."
---

# RC4

RC4 is a stream cipher with a key of 1 to 256 bytes. It XORs a keystream with the data, so encryption and decryption are the same operation. The algorithm has no nonce or IV.

:::warning Do not use RC4 for new designs

RC4 is broken: its keystream has biases that allow plaintext recovery, and RFC 7465 prohibits it in TLS. NoxTLS provides it only so that you can read or write data in legacy formats. Use [ChaCha20-Poly1305](./chacha20_poly1305.md) or [AES GCM](./aes_gcm.md) for everything else.

:::

## Header and build flags

```c
#include "noxtls_rc4.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_RC4` (default ON). Turn it off if you do not need legacy interoperability. |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Types and constants

| Item | Size |
|---|---|
| `NOXTLS_RC4_KEY_MIN_BYTES` | 1 |
| `NOXTLS_RC4_KEY_MAX_BYTES` | 256 |
| `noxtls_rc4_context_t` | Streaming context. Caller-allocated, 258 bytes. The state is equivalent to the key: wipe it with `noxtls_secure_zero` when done. |
| Output | Same length as the input. May be the input buffer (in place). |

`noxtls_rc4_encrypt` and `noxtls_rc4_decrypt` are one-shot and wipe their internal context. With `noxtls_rc4_init` and `noxtls_rc4_process` you own the context. There is no final or free function.

## Example

```c
/* RC4: RFC 6229 keystream vector (40-bit key), then a streaming round trip. Legacy interoperability only. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_rc4.h"
#include "noxtls_memory.h"

int main(void)
{
    static const uint8_t key[5] = { 0x01, 0x02, 0x03, 0x04, 0x05 };
    static const uint8_t zeros[8] = { 0 };
    static const uint8_t expected_keystream[8] = { 0xb2, 0x39, 0x63, 0x05, 0xf0, 0x3d, 0xc0, 0x27 };
    static const uint8_t msg[] = "legacy payload";
    uint8_t out[8];
    uint8_t cipher[sizeof(msg)];
    uint8_t plain[sizeof(msg)];
    noxtls_rc4_context_t ctx;

    /* Encrypting zeros returns the raw keystream. */
    if ((noxtls_rc4_encrypt(key, (uint32_t)sizeof(key), zeros, (uint32_t)sizeof(zeros), out) != NOXTLS_RETURN_SUCCESS) ||
        (memcmp(out, expected_keystream, sizeof(out)) != 0)) {
        return 1;
    }

    /* Streaming encrypt in two chunks, one-shot decrypt. */
    if (noxtls_rc4_init(&ctx, key, (uint32_t)sizeof(key)) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if ((noxtls_rc4_process(&ctx, msg, cipher, 6U) != NOXTLS_RETURN_SUCCESS) ||
        (noxtls_rc4_process(&ctx, &msg[6], &cipher[6], (uint32_t)sizeof(msg) - 6U) != NOXTLS_RETURN_SUCCESS)) {
        noxtls_secure_zero(&ctx, sizeof(ctx));
        return 1;
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));      /* the state is key-equivalent */

    if ((noxtls_rc4_decrypt(key, (uint32_t)sizeof(key), cipher, (uint32_t)sizeof(cipher), plain) != NOXTLS_RETURN_SUCCESS) ||
        (memcmp(plain, msg, sizeof(msg)) != 0)) {
        return 1;
    }
    printf("RC4 ok\n");
    return 0;
}
```

## Functions

### `noxtls_rc4_init`

```c
noxtls_return_t noxtls_rc4_init(noxtls_rc4_context_t *ctx,
                                                        const uint8_t *key,
                                                        uint32_t key_len);
```



### `noxtls_rc4_process`

```c
noxtls_return_t noxtls_rc4_process(noxtls_rc4_context_t *ctx,
                                   const uint8_t *input,
                                   uint8_t *output,
                                   uint32_t input_len);
```

Encrypt or decrypt data by XOR with the RC4 keystream.

Encryption and decryption are the same operation. Calls can be chained; the keystream position is kept in ctx.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_rc4_init.
- `input` (in): Input bytes, input_len bytes. Must not be NULL.
- `output` (out): Caller-allocated buffer of input_len bytes. May be exactly input (in place).
- `input_len` (in): Length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx, input or output is NULL.

### `noxtls_rc4_encrypt`

```c
noxtls_return_t noxtls_rc4_encrypt(const uint8_t *key,
                                   uint32_t key_len,
                                   const uint8_t *input,
                                   uint32_t input_len,
                                   uint8_t *output);
```

Encrypt a buffer with RC4 in one call.

Runs noxtls_rc4_init and noxtls_rc4_process on a stack context and wipes it. The API has no nonce: every call with the same key produces the same keystream, so a key must encrypt one message only.

**Parameters:**

- `key` (in): Key bytes, key_len bytes. Not retained.
- `key_len` (in): Key length in bytes, 1 to 256.
- `input` (in): Plaintext, input_len bytes. Must not be NULL.
- `input_len` (in): Plaintext length in bytes.
- `output` (out): Caller-allocated buffer of input_len bytes. May be exactly input (in place).

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, input or output is NULL. NOXTLS_RETURN_FAILED if key_len is out of range.

### `noxtls_rc4_decrypt`

```c
noxtls_return_t noxtls_rc4_decrypt(const uint8_t *key,
                                   uint32_t key_len,
                                   const uint8_t *input,
                                   uint32_t input_len,
                                   uint8_t *output);
```

Decrypt a buffer with RC4 in one call.

Identical to noxtls_rc4_encrypt: the stream cipher is its own inverse.

**Parameters:**

- `key` (in): Key bytes, key_len bytes. Not retained.
- `key_len` (in): Key length in bytes, 1 to 256.
- `input` (in): Ciphertext, input_len bytes. Must not be NULL.
- `input_len` (in): Ciphertext length in bytes.
- `output` (out): Caller-allocated buffer of input_len bytes. May be exactly input (in place).

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, input or output is NULL. NOXTLS_RETURN_FAILED if key_len is out of range.

### `noxtls_rc4_self_test`

```c
noxtls_return_t noxtls_rc4_self_test(void);
```

Run the RC4 known-answer self-test (RFC 6229 vectors).

**Returns:** NOXTLS_RETURN_SUCCESS if every vector matches. NOXTLS_RETURN_FAILED otherwise.

## Security notes

- Because there is no nonce, every one-shot call with the same key produces the same keystream. A key must encrypt one message only. Legacy protocols that need several messages per key mix an IV into the key themselves.
- RC4 does not detect modification.
- An out-of-range key length is reported as `NOXTLS_RETURN_FAILED`, not `NOXTLS_RETURN_INVALID_PARAM`.

## See also

- [ChaCha20](./chacha20.md) for a modern stream cipher
- [Encryption](./encryption.md) for the cipher overview

---
sidebar_position: 14
title: "ChaCha20-Poly1305"
description: "ChaCha20-Poly1305 C API reference for NoxTLS: functions, parameters and return values."
---

# ChaCha20-Poly1305

ChaCha20-Poly1305 (RFC 8439) is an AEAD: one call encrypts the plaintext with ChaCha20 and authenticates the ciphertext and optional associated data (AAD) with Poly1305. TLS 1.2 and TLS 1.3 use it as `TLS_CHACHA20_POLY1305_SHA256`. It is the recommended AEAD on targets without AES hardware.

This page also documents the Poly1305 one-time authenticator, which the AEAD uses internally.

## Header and build flags

```c
#include "noxtls_chacha20_poly1305.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_CHACHA20_POLY1305` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Sizes and types

| Item | Size |
|---|---|
| Key | `NOXTLS_CHACHA20_POLY1305_KEY_SIZE` = 32 bytes |
| Nonce | `NOXTLS_CHACHA20_POLY1305_NONCE_SIZE` = 12 bytes |
| Tag | `NOXTLS_CHACHA20_POLY1305_TAG_SIZE` = 16 bytes |
| AAD | Any length, may be empty (`NULL` with length 0) |
| Plaintext and ciphertext | Any length up to the `uint32_t` range, equal to each other. `NULL` is accepted for length 0. |
| Buffers | Caller-allocated. Output may be exactly the input buffer (in place). Partial overlap is not supported. |
| Poly1305 key | `POLY1305_KEY_SIZE` = 32 bytes, one-time |
| Poly1305 tag | `POLY1305_TAG_SIZE` = 16 bytes |
| `noxtls_poly1305_context_t` | Caller-allocated, 80 bytes. Holds the one-time key. |

The AEAD functions are one-shot. Decryption verifies the tag in constant time before it decrypts anything. On a tag mismatch it returns `NOXTLS_RETURN_BAD_DATA` and leaves the plaintext buffer untouched.

The Poly1305 functions are a separate, lower-level interface. `noxtls_poly1305_final` does not wipe the context: wipe it with `noxtls_secure_zero`.

## Example

```c
/* ChaCha20-Poly1305 AEAD: RFC 8439 section 2.8.2 vector, decrypt, and tamper rejection. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_chacha20_poly1305.h"

int main(void)
{
    static const uint8_t nonce[NOXTLS_CHACHA20_POLY1305_NONCE_SIZE] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47 };
    static const uint8_t aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7 };
    static const uint8_t msg[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
        "sunscreen would be it.";
    static const uint8_t expected_tag[NOXTLS_CHACHA20_POLY1305_TAG_SIZE] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91 };
    uint8_t key[NOXTLS_CHACHA20_POLY1305_KEY_SIZE];
    uint8_t cipher[sizeof(msg) - 1U];
    uint8_t plain[sizeof(msg) - 1U];
    uint8_t tag[NOXTLS_CHACHA20_POLY1305_TAG_SIZE];
    uint32_t len = (uint32_t)sizeof(msg) - 1U;
    noxtls_return_t rc;

    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)(0x80U + i);
    }

    /* The nonce must never repeat for this key. */
    rc = noxtls_chacha20_poly1305_encrypt(key, nonce, aad, (uint32_t)sizeof(aad), msg, len, cipher, tag);
    if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(tag, expected_tag, sizeof(tag)) != 0)) {
        return 1;
    }

    rc = noxtls_chacha20_poly1305_decrypt(key, nonce, aad, (uint32_t)sizeof(aad), cipher, len, tag, plain);
    if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(plain, msg, len) != 0)) {
        return 1;
    }

    /* A modified ciphertext fails with NOXTLS_RETURN_BAD_DATA before anything is decrypted. */
    cipher[10] ^= 0x01U;
    rc = noxtls_chacha20_poly1305_decrypt(key, nonce, aad, (uint32_t)sizeof(aad), cipher, len, tag, plain);
    if (rc != NOXTLS_RETURN_BAD_DATA) {
        return 1;
    }
    printf("ChaCha20-Poly1305 ok\n");
    return 0;
}
```

## Security notes

- Never reuse a nonce with the same key. A repeat reveals the XOR of the plaintexts and allows forgeries. Use a message counter, as TLS does.
- Treat `NOXTLS_RETURN_BAD_DATA` as a forgery attempt or corruption and discard the message.
- Put everything the receiver uses to interpret the message into the AAD: protocol version, message type, sequence number.
- A Poly1305 key authenticates one message only. If you call the Poly1305 functions directly, derive a fresh key for every message. Compare tags with `noxtls_ct_memcmp`.
- Several internal failures of the AEAD functions are reported as `NOXTLS_RETURN_NULL`. Treat any value other than `NOXTLS_RETURN_SUCCESS` as failure and do not use the output.

## See also

- [ChaCha20](./chacha20.md) for the bare stream cipher
- [AES GCM](./aes_gcm.md) for the AES-based AEAD

## API

### `noxtls_poly1305_init`

```c
noxtls_return_t noxtls_poly1305_init(noxtls_poly1305_context_t *ctx, const uint8_t *key);
```

Initialize Poly1305 context

**Parameters:**

- `ctx`: Poly1305 context to initialize
- `key`: MAC key (32 bytes)

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_poly1305_update`

```c
noxtls_return_t noxtls_poly1305_update(noxtls_poly1305_context_t *ctx, const uint8_t *data, uint32_t data_len);
```

Update Poly1305 with data

**Parameters:**

- `ctx`: Poly1305 context (must be initialized)
- `data`: Data to authenticate
- `data_len`: Length of data in bytes

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_poly1305_final`

```c
noxtls_return_t noxtls_poly1305_final(noxtls_poly1305_context_t *ctx, uint8_t *tag);
```

Finalize Poly1305 and generate tag

**Parameters:**

- `ctx`: Poly1305 context (must be initialized and updated)
- `tag`: Output tag (16 bytes)

**Returns:** NOXTLS_RETURN_SUCCESS on success

**Note:** The context (key r, s and the accumulator) is zeroed on return, also on failure; call noxtls_poly1305_init() before reusing it.

### `noxtls_poly1305_mac`

```c
noxtls_return_t noxtls_poly1305_mac(const uint8_t *key, const uint8_t *data, uint32_t data_len, uint8_t *tag);
```

Compute Poly1305 MAC (convenience function)

**Parameters:**

- `key`: MAC key (32 bytes)
- `data`: Data to authenticate
- `data_len`: Length of data in bytes
- `tag`: Output tag (16 bytes)

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_chacha20_poly1305_encrypt`

```c
noxtls_return_t noxtls_chacha20_poly1305_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint8_t *tag);
```

Encrypt and authenticate data using ChaCha20-Poly1305

**Parameters:**

- `key`: Encryption key (32 bytes)
- `nonce`: Nonce (12 bytes)
- `aad`: Additional authenticated data (can be NULL if aad_len is 0)
- `aad_len`: Length of AAD in bytes
- `plaintext`: Plaintext to encrypt (can be NULL if plaintext_len is 0)
- `plaintext_len`: Length of plaintext in bytes
- `ciphertext`: Output buffer for ciphertext (must be at least plaintext_len bytes). May be exactly the plaintext buffer (in-place encryption, ciphertext == plaintext); partially overlapping buffers are not supported. The tag is computed over the ciphertext after it has been written.
- `tag`: Output buffer for authentication tag (must be at least 16 bytes)

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_chacha20_poly1305_decrypt`

```c
noxtls_return_t noxtls_chacha20_poly1305_decrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t ciphertext_len, const uint8_t *tag, uint8_t *plaintext);
```

Decrypt and verify data using ChaCha20-Poly1305

**Parameters:**

- `key`: Encryption key (32 bytes)
- `nonce`: Nonce (12 bytes)
- `aad`: Additional authenticated data (can be NULL if aad_len is 0)
- `aad_len`: Length of AAD in bytes
- `ciphertext`: Ciphertext to decrypt (can be NULL if ciphertext_len is 0)
- `ciphertext_len`: Length of ciphertext in bytes
- `tag`: Authentication tag to verify (16 bytes)
- `plaintext`: Output buffer for plaintext (must be at least ciphertext_len bytes). May be exactly the ciphertext buffer (in-place decryption, plaintext == ciphertext); partially overlapping buffers are not supported. The tag is verified over the ciphertext before any byte is decrypted; on mismatch the buffer is left untouched.

**Returns:** NOXTLS_RETURN_SUCCESS on success (authentication verified), NOXTLS_RETURN_BAD_DATA on auth failure

### `noxtls_chacha20_poly1305_self_test`

```c
noxtls_return_t noxtls_chacha20_poly1305_self_test(void);
```

Self-test function

**Returns:** NOXTLS_RETURN_SUCCESS on success (all tests passed)

### `noxtls_chacha20_poly1305_encrypt_accel_port`

```c
noxtls_return_t noxtls_chacha20_poly1305_encrypt_accel_port(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint8_t *tag);
```

Optional platform hardware hook for one-shot ChaCha20-Poly1305 encryption.

### `noxtls_chacha20_poly1305_decrypt_accel_port`

```c
noxtls_return_t noxtls_chacha20_poly1305_decrypt_accel_port(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t ciphertext_len, const uint8_t *tag, uint8_t *plaintext);
```

Optional platform hardware hook for one-shot ChaCha20-Poly1305 decryption.

### `noxtls_xchacha20_poly1305_encrypt`

```c
noxtls_return_t noxtls_xchacha20_poly1305_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint8_t *tag);
```

One-shot XChaCha20-Poly1305 encryption (24-byte nonce). Buffer rules are those of noxtls_chacha20_poly1305_encrypt().

### `noxtls_xchacha20_poly1305_decrypt`

```c
noxtls_return_t noxtls_xchacha20_poly1305_decrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t ciphertext_len, const uint8_t *tag, uint8_t *plaintext);
```

One-shot XChaCha20-Poly1305 decryption; the tag is checked first.

### `noxtls_chacha20_poly1305_abort`

```c
void noxtls_chacha20_poly1305_abort(noxtls_chacha20_poly1305_context_t *ctx);
```

Abandon an operation: wipe the context and unverified plaintext.

### `noxtls_chacha20_poly1305_init`

```c
noxtls_return_t noxtls_chacha20_poly1305_init(noxtls_chacha20_poly1305_context_t *ctx, const uint8_t *key, const uint8_t *nonce, uint32_t nonce_len, noxtls_aead_dir_t dir);
```

Start an operation.

**Parameters:**

- `ctx`: Context to initialize.
- `key`: 32-byte key.
- `nonce`: Nonce; never reuse it with the same key.
- `nonce_len`: 12 (ChaCha20-Poly1305) or, with NOXTLS_FEATURE_XCHACHA20_POLY1305, 24 (XChaCha20-Poly1305).
- `dir`: NOXTLS_AEAD_ENCRYPT, NOXTLS_AEAD_DECRYPT or NOXTLS_AEAD_DECRYPT_UNVERIFIED.

### `noxtls_chacha20_poly1305_update_aad`

```c
noxtls_return_t noxtls_chacha20_poly1305_update_aad(noxtls_chacha20_poly1305_context_t *ctx, const uint8_t *aad, uint32_t aad_len);
```

Add associated data, before the first noxtls_chacha20_poly1305_update().

### `noxtls_chacha20_poly1305_update`

```c
noxtls_return_t noxtls_chacha20_poly1305_update(noxtls_chacha20_poly1305_context_t *ctx, const uint8_t *in, uint32_t len, uint8_t *out);
```

Encrypt or decrypt the next `len` bytes (`out` may equal `in`). With NOXTLS_AEAD_DECRYPT the `out` pointers must form one contiguous buffer whose content must not be used before verification succeeds.

### `noxtls_chacha20_poly1305_finish`

```c
noxtls_return_t noxtls_chacha20_poly1305_finish(noxtls_chacha20_poly1305_context_t *ctx, uint8_t *tag);
```

Finish an encryption and write the 16-byte tag.

### `noxtls_chacha20_poly1305_verify_finish`

```c
noxtls_return_t noxtls_chacha20_poly1305_verify_finish(noxtls_chacha20_poly1305_context_t *ctx, const uint8_t *tag);
```

Finish a decryption with a constant-time comparison of the 16-byte tag.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on tag mismatch, or an error.


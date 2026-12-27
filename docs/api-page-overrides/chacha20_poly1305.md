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

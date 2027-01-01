---
sidebar_position: 9
title: "AES CCM"
description: "AES CCM C API reference for NoxTLS: functions, parameters and return values."
---

# AES CCM

AES-CCM (Counter with CBC-MAC, NIST SP 800-38C, RFC 3610) is an AEAD mode built from AES only: CBC-MAC for authentication and CTR for encryption. It is required by Bluetooth LE, IEEE 802.15.4, Zigbee, Thread and the TLS `AES_128_CCM` and `AES_128_CCM_8` cipher suites.

## Header and build flags

```c
#include "noxtls_aes_ccm.h"
```

| Item | Value |
|---|---|
| CMake options | `NOXTLS_CFG_FEATURE_AES` (default ON), `NOXTLS_CFG_FEATURE_AES_CCM` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

Each key size has its own switch: `NOXTLS_CFG_FEATURE_AES_128`, `NOXTLS_CFG_FEATURE_AES_192`, `NOXTLS_CFG_FEATURE_AES_256` (all default ON). A call with a disabled key size returns `NOXTLS_RETURN_NOT_SUPPORTED`.

## Sizes and types

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_AES_128_BIT`, `NOXTLS_AES_192_BIT` or `NOXTLS_AES_256_BIT` |
| Block | `NOXTLS_AES_BLOCK_LENGTH` = 16 bytes |
| Nonce | 7 to 13 bytes, chosen per call with `nonce_len`. |
| Tag | 4, 6, 8, 10, 12, 14 or 16 bytes, chosen per call with `tag_len`. |
| Maximum message | 2^(8 * (15 - `nonce_len`)) - 1 bytes: 65535 bytes for a 13-byte nonce, 16777215 bytes for a 12-byte nonce. Longer input returns `NOXTLS_RETURN_INVALID_PARAM`. |
| AAD | Any length, may be empty (`NULL` with length 0). |
| Buffers | Caller-allocated. Output may be exactly the input buffer (in place). Partial overlap is not supported. |

The interface is one-shot. On any failure the output buffer is wiped. CCM authenticates the plaintext, so decryption decrypts the buffer first, compares the tag in constant time, and wipes the buffer on mismatch before it returns `NOXTLS_RETURN_BAD_DATA`.

## Example

```c
/* AES-128-CCM with a 13-byte nonce and 8-byte tag: RFC 3610 packet vector 1. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aes.h"
#include "noxtls_aes_ccm.h"

int main(void)
{
    static const uint8_t key[16] = {
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf };
    static const uint8_t nonce[13] = {
        0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xa0,
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5 };
    static const uint8_t aad[8] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
    static const uint8_t msg[23] = {
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e };
    static const uint8_t expected_cipher[23] = {
        0x58, 0x8c, 0x97, 0x9a, 0x61, 0xc6, 0x63, 0xd2, 0xf0, 0x66, 0xd0, 0xc2,
        0xc0, 0xf9, 0x89, 0x80, 0x6d, 0x5f, 0x6b, 0x61, 0xda, 0xc3, 0x84 };
    static const uint8_t expected_tag[8] = { 0x17, 0xe8, 0xd1, 0x2c, 0xfd, 0xf9, 0x26, 0xe0 };
    uint8_t cipher[sizeof(msg)];
    uint8_t plain[sizeof(msg)];
    uint8_t tag[8];
    noxtls_return_t rc;

    rc = noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT,
                                nonce, (uint32_t)sizeof(nonce),
                                aad, (uint32_t)sizeof(aad),
                                msg, (uint32_t)sizeof(msg),
                                cipher, tag, (uint32_t)sizeof(tag));
    if ((rc != NOXTLS_RETURN_SUCCESS) ||
        (memcmp(cipher, expected_cipher, sizeof(cipher)) != 0) ||
        (memcmp(tag, expected_tag, sizeof(tag)) != 0)) {
        return 1;
    }

    rc = noxtls_aes_ccm_decrypt(key, NOXTLS_AES_128_BIT,
                                nonce, (uint32_t)sizeof(nonce),
                                aad, (uint32_t)sizeof(aad),
                                cipher, (uint32_t)sizeof(cipher),
                                tag, (uint32_t)sizeof(tag), plain);
    if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(plain, msg, sizeof(msg)) != 0)) {
        return 1;
    }

    /* A wrong tag fails with NOXTLS_RETURN_BAD_DATA and plain is wiped. */
    tag[0] ^= 0x80U;
    rc = noxtls_aes_ccm_decrypt(key, NOXTLS_AES_128_BIT,
                                nonce, (uint32_t)sizeof(nonce),
                                aad, (uint32_t)sizeof(aad),
                                cipher, (uint32_t)sizeof(cipher),
                                tag, (uint32_t)sizeof(tag), plain);
    if (rc != NOXTLS_RETURN_BAD_DATA) {
        return 1;
    }
    printf("AES-128-CCM ok\n");
    return 0;
}
```

## Security notes

- Never reuse a nonce with the same key. Use a counter or another value that is unique per message.
- Fix the nonce length and tag length in your protocol. Do not let the peer choose them per message.
- Short tags make forgery easier: a 4-byte tag is guessed once in 2^32 attempts. Use 16 bytes unless the protocol fixes a shorter tag, and never fewer than 8 for new designs.
- Treat `NOXTLS_RETURN_BAD_DATA` as a forgery attempt or corruption and discard the message.

## See also

- [AES GCM](./aes_gcm.md)
- [NoxV CCM acceleration](../noxv-ccm-acceleration.md)
- [AES](./aes.md) for the platform hooks `noxtls_aes_ccm_encrypt_accel_port` and `noxtls_aes_ccm_decrypt_accel_port`

## API

### `noxtls_aes_ccm_encrypt`

```c
noxtls_return_t noxtls_aes_ccm_encrypt(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint8_t *tag, uint32_t tag_len);
```

AES-CCM encrypt (authenticated encryption).

**Parameters:**

- `key`: AES key
- `type`: AES key size (NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT, NOXTLS_AES_256_BIT)
- `nonce`: Nonce (7..13 bytes; length must match L = 15 - nonce_len, L in 2..8)
- `nonce_len`: Nonce length in bytes (7, 8, 9, 10, 11, 12, or 13)
- `aad`: Optional associated data (may be NULL if aad_len == 0)
- `aad_len`: Length of AAD in bytes
- `plaintext`: Plaintext to encrypt
- `plaintext_len`: Length of plaintext (max 2^(8*L)-1 bytes for L = 15 - nonce_len)
- `ciphertext`: Output ciphertext (same length as plaintext; may equal plaintext)
- `tag`: Authentication tag (4, 6, 8, 10, 12, 14, or 16 bytes)
- `tag_len`: Tag length in bytes

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_* on invalid parameters or failure In-place operation: the output buffer may be exactly the input buffer (output == input, e.g. TLS records encrypted/decrypted in place). Partially overlapping buffers (output != input but overlapping) are not supported. On any failure the output is wiped, so with in-place use a rejected record's ciphertext is destroyed; no unauthenticated plaintext is ever returned. Accelerator ports selected through the *_accel_port hooks must preserve this exact-aliasing guarantee.

### `noxtls_aes_ccm_decrypt`

```c
noxtls_return_t noxtls_aes_ccm_decrypt(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t ciphertext_len, const uint8_t *tag, uint32_t tag_len, uint8_t *plaintext);
```

AES-CCM decrypt (verify tag and decrypt).

**Parameters:**

- `key`: AES key
- `type`: AES key size
- `nonce`: Nonce (same length as used in encrypt)
- `nonce_len`: Nonce length in bytes
- `aad`: Optional associated data (may be NULL if aad_len == 0)
- `aad_len`: Length of AAD in bytes
- `ciphertext`: Ciphertext to decrypt
- `ciphertext_len`: Length of ciphertext
- `tag`: Expected authentication tag
- `tag_len`: Tag length in bytes
- `plaintext`: Output plaintext (same length as ciphertext; may equal ciphertext). In-place operation: the output buffer may be exactly the input buffer (output == input, e.g. TLS records encrypted/decrypted in place). Partially overlapping buffers (output != input but overlapping) are not supported. On any failure the output is wiped, so with in-place use a rejected record's ciphertext is destroyed; no unauthenticated plaintext is ever returned. Accelerator ports selected through the *_accel_port hooks must preserve this exact-aliasing guarantee. The tag is checked after the in-place CTR pass; on mismatch the buffer is wiped before returning NOXTLS_RETURN_BAD_DATA.

**Returns:** NOXTLS_RETURN_SUCCESS on success (tag verified), NOXTLS_RETURN_BAD_DATA on auth failure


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

Encrypt and authenticate with AES-CCM (NIST SP 800-38C, RFC 3610).

One-shot AEAD with a selectable nonce and tag length. The length field size is L = 15 - nonce_len, which bounds the message to 2^(8*L) - 1 bytes. The output buffer may be exactly the input buffer (in place, as used for TLS records). Partially overlapping buffers are not supported. Platform accelerator hooks must keep this guarantee. On any failure ciphertext and tag are wiped.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `nonce` (in): Nonce, nonce_len bytes. Must never repeat under the same key.
- `nonce_len` (in): Nonce length in bytes, 7 to 13. TLS and DTLS use 12; Bluetooth LE and IEEE 802.15.4 use 13.
- `aad` (in): Additional authenticated data, aad_len bytes. May be NULL when aad_len is 0.
- `aad_len` (in): AAD length in bytes.
- `plaintext` (in): Plaintext, plaintext_len bytes. Must not be NULL, even when plaintext_len is 0.
- `plaintext_len` (in): Plaintext length in bytes. At most 65535 for a 13-byte nonce and 16777215 for a 12-byte nonce.
- `ciphertext` (out): Caller-allocated buffer of plaintext_len bytes. Must not be NULL. May be exactly plaintext.
- `tag` (out): Receives tag_len bytes of authentication tag. Caller-allocated.
- `tag_len` (in): Tag length in bytes: 4, 6, 8, 10, 12, 14 or 16. Use 16 unless the protocol fixes a shorter tag.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, nonce, plaintext, ciphertext or tag is NULL, or aad is NULL with aad_len not 0. NOXTLS_RETURN_INVALID_PARAM for an invalid nonce_len or tag_len, or a plaintext_len or aad_len beyond the limits. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aes_ccm_decrypt`

```c
noxtls_return_t noxtls_aes_ccm_decrypt(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t ciphertext_len, const uint8_t *tag, uint32_t tag_len, uint8_t *plaintext);
```

Verify and decrypt with AES-CCM (NIST SP 800-38C, RFC 3610).

CCM authenticates the plaintext, so the buffer is decrypted first and the tag is then compared in constant time. On mismatch, and on any other failure, the output is wiped before return, so no unauthenticated plaintext is returned and with in-place use the rejected ciphertext is destroyed. The output buffer may be exactly the input buffer (in place, as used for TLS records). Partially overlapping buffers are not supported. Platform accelerator hooks must keep this guarantee.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `nonce` (in): Nonce used for encryption, nonce_len bytes.
- `nonce_len` (in): Nonce length in bytes, 7 to 13.
- `aad` (in): Additional authenticated data, identical to the encryption call. May be NULL when aad_len is 0.
- `aad_len` (in): AAD length in bytes.
- `ciphertext` (in): Ciphertext, ciphertext_len bytes (without the tag). Must not be NULL.
- `ciphertext_len` (in): Ciphertext length in bytes. Same limits as plaintext_len for noxtls_aes_ccm_encrypt.
- `tag` (in): Authentication tag to verify, tag_len bytes.
- `tag_len` (in): Tag length in bytes: 4, 6, 8, 10, 12, 14 or 16.
- `plaintext` (out): Caller-allocated buffer of ciphertext_len bytes. Must not be NULL. May be exactly ciphertext.

**Returns:** NOXTLS_RETURN_SUCCESS when the tag is valid and plaintext is written. NOXTLS_RETURN_BAD_DATA on tag mismatch (plaintext wiped). NOXTLS_RETURN_NULL for a NULL pointer. NOXTLS_RETURN_INVALID_PARAM for an invalid nonce_len, tag_len or length. NOXTLS_RETURN_NOT_SUPPORTED or NOXTLS_RETURN_INVALID_KEY_SIZE for an unusable key size.


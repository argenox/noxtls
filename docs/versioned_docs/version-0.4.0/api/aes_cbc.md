---
sidebar_position: 4
title: "AES CBC"
description: "AES CBC C API reference for NoxTLS: functions, parameters and return values."
---

# AES CBC

AES-CBC (Cipher Block Chaining, NIST SP 800-38A) XORs each plaintext block with the previous ciphertext block before encrypting it. The first block is XORed with a 16-byte IV. CBC gives confidentiality only. TLS 1.2 CBC cipher suites and many file formats use it.

## Header and build flags

```c
#include "noxtls_aes.h"
```

| Item | Value |
|---|---|
| CMake options | `NOXTLS_CFG_FEATURE_AES` (default ON), `NOXTLS_CFG_FEATURE_AES_CBC` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

Each key size has its own switch: `NOXTLS_CFG_FEATURE_AES_128`, `NOXTLS_CFG_FEATURE_AES_192`, `NOXTLS_CFG_FEATURE_AES_256` (all default ON). A call with a disabled key size returns `NOXTLS_RETURN_NOT_SUPPORTED`.

## Sizes and types

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_AES_128_BIT`, `NOXTLS_AES_192_BIT` or `NOXTLS_AES_256_BIT` |
| Block | `NOXTLS_AES_BLOCK_LENGTH` = 16 bytes |
| IV | 16 bytes. `NULL` selects an all-zero IV. |
| Encrypt input | Any length. A final partial block is padded with zero bytes. Pass whole blocks and apply your own padding (the example uses PKCS#7) when the receiver must recover the exact length. |
| Encrypt output | Input length rounded up to a multiple of 16. Caller-allocated. |
| Decrypt input | A multiple of 16 bytes. Other lengths return `NOXTLS_RETURN_INVALID_BLOCK_SIZE`. |
| Decrypt output | Same length as the input. May be the input buffer (in place). Padding is not removed. |

The functions are one-shot and keep no state. For data that arrives in chunks, use the streaming interface on the [AES](./aes.md) page.

## Example

```c
/* AES-128-CBC with caller-side PKCS#7 padding. First block checked against NIST SP 800-38A F.2.1. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aes.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
    /* Use a fresh random IV per message (see drbg_generate). Fixed here to match the vector. */
    static const uint8_t iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    static const uint8_t msg[20] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        'n', 'o', 'x', '!' };
    static const uint8_t expected_block0[16] = {
        0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
        0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d };
    uint8_t padded[32];
    uint8_t cipher[32];
    uint8_t plain[32];
    uint32_t padded_len = (uint32_t)((sizeof(msg) / 16U) + 1U) * 16U;
    uint8_t pad = (uint8_t)(padded_len - sizeof(msg));

    /* PKCS#7: append pad bytes, each equal to the pad length. The library does not do this. */
    memcpy(padded, msg, sizeof(msg));
    memset(&padded[sizeof(msg)], pad, pad);

    if (noxtls_aes_encrypt_cbc(key, padded, padded_len, iv, cipher, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(cipher, expected_block0, 16) != 0) {
        return 1;
    }

    /* Authenticate iv and cipher (for example with HMAC) before you decrypt data from a peer. */
    if (noxtls_aes_decrypt_cbc(key, cipher, padded_len, iv, plain, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    pad = plain[padded_len - 1U];
    if ((pad == 0U) || (pad > 16U) || ((padded_len - pad) != sizeof(msg)) || (memcmp(plain, msg, sizeof(msg)) != 0)) {
        return 1;
    }
    printf("AES-128-CBC ok, %u plaintext bytes\n", (unsigned)(padded_len - pad));
    return 0;
}
```

## Security notes

- Use a new unpredictable IV for every message: 16 bytes from the [DRBG](./drbg.md). Send it with the ciphertext; it is not secret. Do not use a fixed IV, a counter, or the previous message's last block.
- CBC does not detect modification. Authenticate the IV and ciphertext with [HMAC](./hmac.md) (encrypt-then-MAC) and verify the MAC before you decrypt.
- Check padding only after the MAC verifies. Reporting padding errors on unauthenticated data creates a padding oracle.
- For new designs use an AEAD mode: [AES GCM](./aes_gcm.md), [AES CCM](./aes_ccm.md) or [ChaCha20-Poly1305](./chacha20_poly1305.md).

## See also

- [AES](./aes.md) for the streaming interface and shared types
- [HMAC](./hmac.md) for encrypt-then-MAC

## API

### `noxtls_aes_encrypt_cbc`

```c
noxtls_return_t noxtls_aes_encrypt_cbc(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aes_type_t type);
```

Encrypt with AES-CBC (NIST SP 800-38A section 6.2).

If data_len is not a multiple of 16, the final partial block is padded with zero bytes and one full ciphertext block is written for it. The padding length is not recorded, so apply PKCS#7 or another unambiguous padding yourself and pass whole blocks when the receiver must recover the exact length. The expanded key is wiped from the stack before return. If the block cipher fails after processing started, output is zeroed.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV. Must be unpredictable and unique per message under one key. NULL selects an all-zero IV, which is only acceptable for single-use keys and test vectors.
- `output` (out): Caller-allocated buffer of data_len rounded up to a multiple of 16 bytes. May be exactly data (in place) when data_len is a multiple of 16.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is within 15 bytes of UINT32_MAX. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aes_decrypt_cbc`

```c
noxtls_return_t noxtls_aes_decrypt_cbc(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aes_type_t type);
```

Decrypt with AES-CBC (NIST SP 800-38A section 6.2).

No padding is removed: the caller strips and validates padding. CBC gives no integrity protection, so authenticate the ciphertext (for example with HMAC) before decrypting. The expanded key is wiped from the stack before return. If the block cipher fails after processing started, output is zeroed.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length of data in bytes.
- `iv` (in): 16-byte IV used for encryption. NULL selects an all-zero IV.
- `output` (out): Caller-allocated buffer of data_len bytes. May be exactly data (in-place decryption, as used for TLS 1.2 CBC records). Partially overlapping buffers are not supported.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.


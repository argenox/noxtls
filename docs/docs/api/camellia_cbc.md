---
sidebar_position: 19
title: "Camellia - CBC"
description: "Camellia in CBC mode (Cipher Block Chaining) in NoxTLS: one-shot encrypt and decrypt functions, sizes, return codes and a complete example."
---

# Camellia - CBC

Camellia-CBC (Cipher Block Chaining) XORs each plaintext block with the previous ciphertext block before encrypting it. The first block is XORed with a 16-byte IV. The rules are the same as for [AES CBC](./aes_cbc.md); only the block cipher differs.

## Header and build flags

```c
#include "noxtls_camellia.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_CAMELLIA` (default ON). All Camellia modes are built together. |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Types and constants

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_CAMELLIA_128_BIT`, `NOXTLS_CAMELLIA_192_BIT` or `NOXTLS_CAMELLIA_256_BIT` |
| Block | `NOXTLS_CAMELLIA_BLOCK_LENGTH` = 16 bytes |
| IV | 16 bytes. `NULL` selects an all-zero IV. |
| Encrypt input | Any length. A final partial block is padded with zero bytes. Pass whole blocks and apply your own padding when the receiver must recover the exact length. |
| Encrypt output | Input length rounded up to a multiple of 16. |
| Decrypt input | A multiple of 16 bytes. Other lengths return `NOXTLS_RETURN_INVALID_BLOCK_SIZE`. Padding is not removed. |

The functions are one-shot and keep no state. Buffers are caller-allocated. For data that arrives in chunks, use the streaming interface on the [Camellia](./camellia.md) page.

## Example

```c
/* Camellia-256-CBC round trip with caller-side PKCS#7 padding. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_camellia.h"

int main(void)
{
    uint8_t key[32];
    /* Use a fresh random IV per message (see drbg_generate). Fixed here for the demo. */
    static const uint8_t iv[16] = {
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf };
    static const uint8_t msg[] = "block cipher message";    /* 21 bytes with the terminator */
    uint8_t padded[32];
    uint8_t cipher[32];
    uint8_t plain[32];
    uint32_t padded_len = (uint32_t)((sizeof(msg) / 16U) + 1U) * 16U;
    uint8_t pad = (uint8_t)(padded_len - sizeof(msg));

    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)i;                                 /* demo key */
    }
    /* PKCS#7: append pad bytes, each equal to the pad length. The library does not do this. */
    memcpy(padded, msg, sizeof(msg));
    memset(&padded[sizeof(msg)], pad, pad);

    if (noxtls_camellia_encrypt_cbc(key, padded, padded_len, iv, cipher, NOXTLS_CAMELLIA_256_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    /* Authenticate iv and cipher before you decrypt data from a peer. */
    if (noxtls_camellia_decrypt_cbc(key, cipher, padded_len, iv, plain, NOXTLS_CAMELLIA_256_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    pad = plain[padded_len - 1U];
    if ((pad == 0U) || (pad > 16U) || ((padded_len - pad) != sizeof(msg)) || (memcmp(plain, msg, sizeof(msg)) != 0)) {
        return 1;
    }
    printf("Camellia-256-CBC ok, %u plaintext bytes\n", (unsigned)(padded_len - pad));
    return 0;
}
```

## Functions

### `noxtls_camellia_encrypt_cbc`

```c
noxtls_return_t noxtls_camellia_encrypt_cbc(const uint8_t *key,
                                            const uint8_t *data,
                                            uint32_t data_len,
                                            const uint8_t *iv,
                                            uint8_t *output,
                                            noxtls_camellia_type_t type);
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
noxtls_return_t noxtls_camellia_decrypt_cbc(const uint8_t *key,
                                            const uint8_t *data,
                                            uint32_t data_len,
                                            const uint8_t *iv,
                                            uint8_t *output,
                                            noxtls_camellia_type_t type);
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

## Security notes

- Use a new unpredictable IV for every message: 16 bytes from the [DRBG](./drbg.md). Send it with the ciphertext.
- CBC does not detect modification. Authenticate the IV and ciphertext with [HMAC](./hmac.md) and verify before you decrypt.
- Check padding only after the MAC verifies, to avoid a padding oracle.
- Prefer AES unless Camellia is required by a protocol, customer or regulator.

## See also

- [Camellia](./camellia.md) for shared types, the streaming interface and the self-test
- [AES CBC](./aes_cbc.md)
